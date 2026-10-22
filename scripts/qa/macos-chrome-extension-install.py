#!/usr/bin/env python3
"""Install an unpacked release extension through Google Chrome's macOS UI.

Google-branded desktop Chrome no longer honors ``--load-extension``.  This
helper drives the supported Developer Mode "Load unpacked" picker in one
disposable, owner-marked profile.  The caller owns the browser process and is
responsible for terminating it after this helper returns.
"""

from __future__ import annotations

import argparse
import ctypes
import importlib.util
import json
import os
import pathlib
import platform
import struct
import subprocess
import sys
import time
from typing import Any


EXPECTED_NAME = "Bypass Gateway Sensor"
PICKER_TIMEOUT_SECONDS = 15


class InstallFailure(RuntimeError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise InstallFailure(message)


def regular_directory(path: pathlib.Path, label: str) -> pathlib.Path:
    require(path.is_dir() and not path.is_symlink(), f"{label} is not a regular directory")
    return path.resolve(strict=True)


def regular_file(path: pathlib.Path, label: str) -> pathlib.Path:
    require(path.is_file() and not path.is_symlink(), f"{label} is not a regular file")
    return path.resolve(strict=True)


def validate_owned_layout(
    profile: pathlib.Path,
    extension: pathlib.Path,
) -> tuple[pathlib.Path, pathlib.Path]:
    profile = regular_directory(profile, "Chrome profile")
    extension = regular_directory(extension, "extension directory")
    require(profile.name in {"profile-1", "profile-2"}, "Chrome profile has an unexpected name")
    require(extension.name == "extension", "extension directory has an unexpected name")
    require(profile.parent == extension.parent, "Chrome profile and extension do not share one run root")
    marker = profile / ".wcf-extension-smoke-owner"
    marker = regular_file(marker, "Chrome profile owner marker")
    token = marker.read_text(encoding="ascii").strip()
    require(len(token) == 16 and all(character in "0123456789abcdef" for character in token),
            "Chrome profile owner marker is invalid")
    run_marker = regular_file(profile.parent / ".wcf-extension-smoke-owner", "run owner marker")
    require(run_marker.read_text(encoding="ascii").strip() == token,
            "Chrome profile owner does not match the run owner")
    return profile, extension


def process_executable(pid: int) -> pathlib.Path:
    require(pid > 1, "browser PID is invalid")
    library = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
    proc_pidpath = library.proc_pidpath
    proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    proc_pidpath.restype = ctypes.c_int
    buffer = ctypes.create_string_buffer(4096)
    length = proc_pidpath(pid, buffer, len(buffer))
    if length <= 0:
        error = ctypes.get_errno()
        raise InstallFailure(f"cannot resolve browser PID executable (errno {error})")
    return pathlib.Path(os.fsdecode(buffer.value)).resolve(strict=True)


def process_arguments(pid: int) -> list[str]:
    # Darwin's KERN_PROCARGS2 returns argc, executable path, argv, then env.
    # Reading the kernel-provided vector avoids unsafe shell-style parsing of
    # paths containing spaces.
    libc = ctypes.CDLL(None, use_errno=True)
    mib = (ctypes.c_int * 3)(1, 49, pid)  # CTL_KERN, KERN_PROCARGS2, pid
    size = ctypes.c_size_t()
    if libc.sysctl(mib, 3, None, ctypes.byref(size), None, 0) != 0:
        raise InstallFailure("cannot size browser process arguments")
    require(0 < size.value <= 1 << 20, "browser process argument vector has an invalid size")
    buffer = ctypes.create_string_buffer(size.value)
    if libc.sysctl(mib, 3, buffer, ctypes.byref(size), None, 0) != 0:
        raise InstallFailure("cannot read browser process arguments")
    raw = buffer.raw[:size.value]
    require(len(raw) >= 5, "browser process argument vector is truncated")
    argument_count = struct.unpack_from("i", raw)[0]
    require(0 < argument_count <= 256, "browser process argument count is invalid")
    position = 4
    try:
        position = raw.index(b"\0", position) + 1  # executable path
        while position < len(raw) and raw[position] == 0:
            position += 1
        arguments: list[str] = []
        for _unused in range(argument_count):
            end = raw.index(b"\0", position)
            arguments.append(os.fsdecode(raw[position:end]))
            position = end + 1
    except (ValueError, UnicodeError) as error:
        raise InstallFailure("browser process argument vector is malformed") from error
    require(len(arguments) == argument_count, "browser process argument vector is incomplete")
    return arguments


def validate_browser_process(pid: int, browser: pathlib.Path, profile: pathlib.Path) -> None:
    browser = regular_file(browser, "Chrome executable")
    require(os.access(browser, os.X_OK), "Chrome executable is not executable")
    require(process_executable(pid) == browser, "browser PID does not execute the selected Chrome binary")
    arguments = process_arguments(pid)
    require(pathlib.Path(arguments[0]).resolve(strict=True) == browser,
            "browser argument vector has the wrong executable")
    profile_arguments = [
        argument.removeprefix("--user-data-dir=")
        for argument in arguments
        if argument.startswith("--user-data-dir=")
    ]
    require(len(profile_arguments) == 1 and
            pathlib.Path(profile_arguments[0]).resolve(strict=True) == profile,
            "browser process does not own the disposable profile")
    require("--remote-debugging-port=0" in arguments, "browser process has no isolated DevTools endpoint")
    require("--no-proxy-server" in arguments, "extension installation browser is not explicitly direct")
    require(not any(argument.startswith(("--load-extension", "--disable-extensions-except"))
                    for argument in arguments),
            "Google Chrome installation must not rely on forbidden command-line extension loading")


def load_cdp_support() -> Any:
    path = pathlib.Path(__file__).with_name("linux-extension-cdp.py")
    path = regular_file(path, "CDP support helper")
    specification = importlib.util.spec_from_file_location("wcf_extension_cdp_support", path)
    require(specification is not None and specification.loader is not None, "cannot load CDP support helper")
    module = importlib.util.module_from_spec(specification)
    sys.modules[specification.name] = module
    specification.loader.exec_module(module)
    return module


PICKER_APPLESCRIPT = r'''
on run argv
  if (count of argv) is not 2 then error "expected browser PID and extension directory"
  set targetPID to (item 1 of argv) as integer
  set extensionDirectory to item 2 of argv
  set deadline to (current date) + 15
  tell application "System Events"
    if UI elements enabled is false then error "Accessibility UI automation is unavailable"
    set chromeProcess to missing value
    repeat with candidateProcess in application processes
      if (unix id of candidateProcess) = (my targetPID) then
        set chromeProcess to candidateProcess
        exit repeat
      end if
    end repeat
    if chromeProcess is missing value then error "owned Google Chrome process is missing"
    tell chromeProcess
      set frontmost to true
      if (count of windows) is not 1 then error "owned Chrome window is missing or ambiguous"
      perform action "AXRaise" of window 1
      repeat until exists sheet 1 of window 1
        if (current date) > (my deadline) then error "Load unpacked picker did not appear"
        delay 0.05
      end repeat
      keystroke "g" using {command down, shift down}
      repeat until exists sheet 1 of sheet 1 of window 1
        if (current date) > (my deadline) then error "Go to Folder prompt did not appear"
        delay 0.05
      end repeat
      tell text field 1 of sheet 1 of sheet 1 of window 1 to perform action "AXPress"
      keystroke "a" using {command down}
      keystroke (my extensionDirectory)
      key code 36
      repeat while exists sheet 1 of sheet 1 of window 1
        if (current date) > (my deadline) then error "Go to Folder prompt did not close"
        delay 0.05
      end repeat
      if not (exists sheet 1 of window 1) then error "Load unpacked picker closed before selection"
      key code 36
      repeat while exists sheet 1 of window 1
        if (current date) > (my deadline) then error "Load unpacked picker did not close"
        delay 0.05
      end repeat
    end tell
  end tell
  return "ok"
end run
'''


def drive_picker(pid: int, extension: pathlib.Path) -> None:
    completed = subprocess.run(
        ["/usr/bin/osascript", "-e", PICKER_APPLESCRIPT, str(pid), str(extension)],
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=PICKER_TIMEOUT_SECONDS + 5,
    )
    require(completed.returncode == 0 and completed.stdout.strip() == "ok",
            "macOS Load unpacked picker automation failed")


def extension_manifest(extension: pathlib.Path, expected_version: str) -> dict[str, Any]:
    manifest_path = regular_file(extension / "manifest.json", "extension manifest")
    with manifest_path.open(encoding="utf-8") as stream:
        manifest = json.load(stream)
    require(manifest.get("manifest_version") == 3, "extension manifest is not Manifest V3")
    require(manifest.get("name") == EXPECTED_NAME, "extension manifest name is wrong")
    require(manifest.get("version") == expected_version, "extension manifest version is wrong")
    return manifest


def installed_extension(cdp: Any, extension: pathlib.Path, expected_version: str) -> dict[str, str]:
    values = cdp.evaluate(
        "(async()=>await chrome.developerPrivate.getExtensionsInfo("
        "{includeDisabled:true,includeTerminated:true}))()"
    )
    matches = [
        item for item in values
        if isinstance(item, dict) and item.get("name") == EXPECTED_NAME
    ] if isinstance(values, list) else []
    require(len(matches) == 1, "expected exactly one installed Bypass Gateway Sensor extension")
    selected = matches[0]
    require(selected.get("location") == "UNPACKED", "installed extension is not unpacked")
    require(selected.get("state") == "ENABLED", "installed extension is not enabled")
    require(selected.get("version") == expected_version, "installed extension version is wrong")
    installed_path = pathlib.Path(selected.get("path") or "")
    require(installed_path.is_dir() and os.path.samefile(installed_path, extension),
            "installed extension path does not match the release extraction")
    extension_id = selected.get("id")
    require(isinstance(extension_id, str) and len(extension_id) == 32 and extension_id.isalpha(),
            "installed extension ID is invalid")
    return {
        "id": extension_id,
        "location": "UNPACKED",
        "name": EXPECTED_NAME,
        "state": "ENABLED",
        "version": expected_version,
    }


def write_exclusive_json(path: pathlib.Path, value: dict[str, Any]) -> None:
    require(path.parent.is_dir() and not path.parent.is_symlink(), "output parent is invalid")
    require(not path.exists() and not path.is_symlink(), "output path already exists")
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        stream.write(json.dumps(value, indent=2, sort_keys=True) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--browser", required=True, type=pathlib.Path)
    parser.add_argument("--browser-pid", required=True, type=int)
    parser.add_argument("--profile-dir", required=True, type=pathlib.Path)
    parser.add_argument("--extension-dir", required=True, type=pathlib.Path)
    parser.add_argument("--expected-version", required=True)
    parser.add_argument("--output", required=True, type=pathlib.Path)
    args = parser.parse_args()

    require(platform.system() == "Darwin", "macOS Chrome UI installation requires Darwin")
    profile, extension = validate_owned_layout(args.profile_dir, args.extension_dir)
    extension_manifest(extension, args.expected_version)
    validate_browser_process(args.browser_pid, args.browser, profile)

    support = load_cdp_support()
    endpoint = support.BrowserEndpoint.from_profile(profile)
    target, session = support.target_session(endpoint, "chrome://extensions/")
    try:
        support.wait_document(session)
        profile_info = session.evaluate(
            "(async()=>await chrome.developerPrivate.getProfileConfiguration())()"
        )
        require(isinstance(profile_info, dict) and profile_info.get("canLoadUnpacked") is True,
                "Chrome profile cannot load an unpacked extension")
        existing = session.evaluate(
            "(async()=>await chrome.developerPrivate.getExtensionsInfo("
            "{includeDisabled:true,includeTerminated:true}))()"
        )
        require(not any(isinstance(item, dict) and item.get("name") == EXPECTED_NAME
                        for item in (existing or [])),
                "Bypass Gateway Sensor is already present before UI installation")
        session.evaluate(
            "(async()=>{await chrome.developerPrivate.updateProfileConfiguration("
            "{inDeveloperMode:true});return true})()",
            user_gesture=True,
        )
        started = session.evaluate(
            "(()=>{window.__wcfLoadState={state:'pending'};"
            "chrome.developerPrivate.loadUnpacked({failQuietly:true,populateError:true})"
            ".then(value=>window.__wcfLoadState={state:'resolved',value})"
            ".catch(error=>window.__wcfLoadState={state:'rejected',error:String(error)});"
            "return 'started'})()",
            user_gesture=True,
        )
        require(started == "started", "Chrome did not start the Load unpacked flow")
        drive_picker(args.browser_pid, extension)
        deadline = time.monotonic() + 15
        selected: dict[str, str] | None = None
        while time.monotonic() < deadline:
            state = session.evaluate("window.__wcfLoadState")
            if isinstance(state, dict) and state.get("state") == "rejected":
                raise InstallFailure("Chrome rejected the selected extension directory")
            try:
                selected = installed_extension(session, extension, args.expected_version)
                break
            except InstallFailure:
                time.sleep(0.1)
        require(selected is not None, "Chrome did not enable the selected unpacked extension")
        profile_info = session.evaluate(
            "(async()=>await chrome.developerPrivate.getProfileConfiguration())()"
        )
        require(profile_info.get("inDeveloperMode") is True, "Chrome Developer Mode did not persist")
        write_exclusive_json(args.output, {
            "extension": selected,
            "installation_method": "chrome_developer_mode_load_unpacked_file_picker",
            "ok": True,
            "profile": profile.name,
        })
    finally:
        session.close()
        endpoint.close_target(target["id"])
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:  # noqa: BLE001 - terminal evidence must be concise
        print(f"macos-chrome-extension-install: {error}", file=sys.stderr)
        raise SystemExit(1)
