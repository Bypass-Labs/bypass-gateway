#!/usr/bin/env python3
"""Static fail-closed assertions for destructive native-harness boundaries."""

import ast
import http.server
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import threading
from unittest import mock


ROOT = pathlib.Path(__file__).resolve().parents[2]
SMOKE = (ROOT / "scripts/qa/macos-client-smoke.sh").read_text(encoding="utf-8")
DASHBOARD_ENROLLMENT = (ROOT / "scripts/qa/macos-dashboard-enrollment.py").read_text(
    encoding="utf-8"
)
PREINSTALL = (ROOT / "deployments/macos/preinstall").read_text(encoding="utf-8")
POSTINSTALL = (ROOT / "deployments/macos/postinstall").read_text(encoding="utf-8")
BUILD_PACKAGE = (ROOT / "deployments/macos/build-package.sh").read_text(encoding="utf-8")
INSTALLER_WELCOME = (ROOT / "deployments/macos/installer-ui/welcome.html").read_text(
    encoding="utf-8"
)
INSTALLER_CONCLUSION = (ROOT / "deployments/macos/installer-ui/conclusion.html").read_text(
    encoding="utf-8"
)
UNINSTALL = (ROOT / "deployments/macos/uninstall.sh").read_text(encoding="utf-8")
INSTALL_WRAPPER = (ROOT / "scripts/install.sh").read_text(encoding="utf-8")
UPSTREAM = (ROOT / "scripts/qa/linux-fake-ai-upstream.py").read_text(encoding="utf-8")
ROOT_SOURCE_STAGE = (ROOT / "scripts/qa/macos-root-source-stage.py").read_text(encoding="utf-8")
ROUTING_MUTATOR = (ROOT / "deployments/macos/wcf-routing-mutator.m").read_text(
    encoding="utf-8"
)
INSTALL_TRANSACTION = (ROOT / "cmd/wcf-client/darwin_install_transaction.go").read_text(
    encoding="utf-8"
)


def require(condition, message):
    if not condition:
        raise SystemExit("test-smoke-safety-contract: " + message)


# Verify the exact browser/transport telemetry and quota persistence contracts.
subprocess.run([sys.executable, str(ROOT / "scripts/qa/test_macos_browser_activity.py")],
               check=True, timeout=30)
subprocess.run([sys.executable, str(ROOT / "scripts/qa/test_macos_installer_readiness.py")],
               check=True, timeout=30)

# Exercise the exact inline ownership logic with disposable native API doubles.
# The platform adapter is compiled separately; no test opens or quits an app.
require("// BEGIN LAUNCHER BROWSER OWNERSHIP" in SMOKE,
        "LaunchServices smoke does not own and normally close its new default browser")
browser_swift = SMOKE.split("<<'LAUNCHER_SWIFT'\n", 1)[1].split("\nLAUNCHER_SWIFT\n", 1)[0]
browser_core = browser_swift.split("// BEGIN LAUNCHER BROWSER OWNERSHIP\n", 1)[1].split(
    "// END LAUNCHER BROWSER OWNERSHIP", 1)[0]
terminal_adapter = "func terminalLauncherSentinel(" + browser_swift.split(
    "func terminalLauncherSentinel(", 1)[1].split("// Diagnostic only:", 1)[0]
require("forceTerminate" not in browser_swift and "kill(" not in browser_swift,
        "browser ownership uses force termination or PID-only signalling")
require("NSWorkspace.shared.openApplication(at: launcherURL, configuration: configuration)" in browser_swift
        and "configuration.createsNewApplicationInstance = true" in browser_swift
        and "DispatchQueue.main.async { observer.complete(application, errorPresent: error != nil) }" in browser_swift,
        "LaunchServices callback does not preserve a new instance and main-runloop observation")
require('"/usr/bin/open"' not in browser_swift and "open.terminationStatus" not in browser_swift,
        "LaunchServices observer still depends on the open -W process-wait race")
require('configuration.arguments = ["ignored", "--tenant-url", "https://launcher.invalid",' in browser_swift
        and '"--app-id", CommandLine.arguments[2]]' in browser_swift,
        "LaunchServices observer changed the launcher canary arguments")
require("LauncherHandoff(deadline: browserNow() + 15" in browser_swift
        and "let browserDeadline = browserNow() + 60" in browser_swift
        and "let deadline = browserNow() + 15" in browser_core,
        "LaunchServices observer changed the handoff, browser or normal-quit deadline")
require('return errno == ESRCH ? "absent" : "unreadable"' in browser_swift,
        "browser diagnostic confuses unreadable process identity with absence")
if sys.platform == "darwin":
    subprocess.run([sys.executable, str(ROOT / "deployments/macos/test-routing-mutator-pac-url.py")],
                   check=True, timeout=40)
    with tempfile.TemporaryDirectory(prefix="wcf-browser-ownership-") as temporary:
        directory = pathlib.Path(temporary)
        (directory / "phase.swift").write_text(browser_swift, encoding="utf-8")
        subprocess.run(["/usr/bin/xcrun", "swiftc", "-module-cache-path",
                        str(directory / "modules"), str(directory / "phase.swift"),
                        "-o", str(directory / "phase")], check=True)
        fixture = r'''
import Foundation
var clock: Double = 100
var checks = 0
var processState = "same"
var launcherIdentityDelay: Double = 0
func browserNow() -> Double { clock }
func browserPump() { clock += 1 }
final class NSRunningApplication {
    static var current: NSRunningApplication?
    var processIdentifier: Int32 = 41
    var record: BrowserIdentity?
    var launchRecord: LauncherIdentity?
    var bundleURL: URL?
    var executableURL: URL?
    var bundleIdentifier: String?
    var ended = false
    var acceptsQuit = true
    var exitAt: Double? = nil
    var quitCalls = 0
    var terminationReadDelay: Double = 0
    var isTerminated: Bool {
        clock += terminationReadDelay
        return ended || (exitAt.map { clock >= $0 } ?? false)
    }
    init() {}
    convenience init?(processIdentifier: Int32) { return nil }
    func isEqual(_ other: NSRunningApplication) -> Bool { self === other }
    func terminate() -> Bool { quitCalls += 1; return acceptsQuit }
}
func currentBrowser(_ pid: Int32) -> NSRunningApplication? { NSRunningApplication.current }
func browserIdentity(_ application: NSRunningApplication) -> BrowserIdentity? { application.record }
func launcherIdentity(_ application: NSRunningApplication) -> LauncherIdentity? {
    clock += launcherIdentityDelay
    return application.launchRecord
}
func browserProcessState(_ identity: BrowserIdentity) -> String { processState }
func check(_ value: @autoclosure () -> Bool, _ message: String) {
    checks += 1
    if !value() { fatalError(message) }
}
func refuses(_ message: String, _ action: () throws -> Void) {
    checks += 1
    do { try action(); fatalError("accepted " + message) } catch BrowserFailure.refused(_) {} catch { fatalError("unexpected error") }
}
'''
        cases = r'''
let good = BrowserIdentity(pid: 41, uid: 502, launched: 95, started: 95,
                           bundle: "/Browser.app", executable: "/Browser.app/Browser")
func app(_ identity: BrowserIdentity? = good) -> NSRunningApplication {
    let result = NSRunningApplication(); result.record = identity
    NSRunningApplication.current = result; return result
}
func claim(_ candidates: [NSRunningApplication], prior: Bool = false) throws -> (NSRunningApplication, BrowserIdentity)? {
    try claimBrowser(candidates, preexisting: prior, bundle: good.bundle, executable: good.executable,
                     uid: 502, notBefore: 90)
}
let absent = try claim([])
check(absent == nil, "no application is not a claimed application")
refuses("preexisting", { _ = try claim([], prior: true) })
let first = app()
refuses("ambiguous", { _ = try claim([first, first]) })
let claimed = try claim([first])
check(claimed!.1 == good, "new matching app must be claimable")
for invalid in [
    BrowserIdentity(pid: 41, uid: 501, launched: 95, started: 95, bundle: good.bundle, executable: good.executable),
    BrowserIdentity(pid: 41, uid: 502, launched: 0, started: 95, bundle: good.bundle, executable: good.executable),
    BrowserIdentity(pid: 41, uid: 502, launched: 95, started: 89, bundle: good.bundle, executable: good.executable),
    BrowserIdentity(pid: 41, uid: 502, launched: 95, started: 95, bundle: "/Other.app", executable: good.executable),
    BrowserIdentity(pid: 41, uid: 502, launched: 95, started: 95, bundle: good.bundle, executable: "/Other")
] { let candidate = app(invalid); refuses("foreign/stale identity", { _ = try claim([candidate]) }); check(candidate.quitCalls == 0, "unowned app was touched") }
let unknown = app(nil)
let unclaimed = try claim([unknown])
check(unclaimed == nil && unknown.quitCalls == 0, "partial metadata must remain unclaimed")
unknown.record = good
let nowObservable = try claim([unknown])
check(nowObservable!.1 == good, "newly observable metadata must permit binding")
let original = app(); _ = app()
refuses("PID reuse on claim", { _ = try claim([original]) })
let replaced = app(); _ = app()
refuses("PID reuse on cleanup", { try quitBrowser(replaced, identity: good) })
check(replaced.quitCalls == 0, "replacement received quit")
let changed = app(); changed.record = BrowserIdentity(pid: 41, uid: 501, launched: 95, started: 95, bundle: good.bundle, executable: good.executable)
refuses("changed metadata", { try quitBrowser(changed, identity: good) })
check(changed.quitCalls == 0, "changed identity received quit")
let ended = app(); ended.ended = true
try quitBrowser(ended, identity: good)
check(ended.quitCalls == 0, "already terminated app was signalled")
let refusing = app(); refusing.acceptsQuit = false
refuses("quit refused", { try quitBrowser(refusing, identity: good) })
check(refusing.quitCalls == 1, "normal quit was not requested exactly once")
let delayed = app(); delayed.exitAt = clock + 3
try quitBrowser(delayed, identity: good)
check(delayed.quitCalls == 1 && delayed.isTerminated, "accepted request was mistaken for observed exit")
let stuck = app(); let before = clock
refuses("quit timeout", { try quitBrowser(stuck, identity: good) })
check(stuck.quitCalls == 1 && clock - before == 15, "normal quit exceeded bound or was repeated")
let exactDeadline = app(); let exactStarted = clock; exactDeadline.exitAt = clock + 15
refuses("quit at exact deadline", { try quitBrowser(exactDeadline, identity: good) })
check(clock - exactStarted == 15 && exactDeadline.quitCalls == 1, "late exit bypassed the original quit deadline")
var stages: [String] = []
processState = "unreadable"
let diagnosed = app(); diagnosed.exitAt = clock + 2
try quitBrowser(diagnosed, identity: good) { stage, terminated, state in
    stages.append(stage)
    check(state == "unreadable", "diagnostic changed unreadable identity")
}
check(stages == ["before_request", "request_returned", "exit_observed"], "quit snapshots changed lifecycle")
processState = "absent"; stages = []
let staleAppKit = app()
refuses("diagnostic absence is not a quit-success bypass", {
    try quitBrowser(staleAppKit, identity: good) { stage, _, _ in stages.append(stage) }
})
check(stages == ["before_request", "request_returned", "deadline"], "timeout snapshot was not retained")

let expectedLauncher = LauncherIdentity(pid: 51, bundle: "/Launcher.app",
    executable: "/Launcher.app/Launcher", identifier: "test.launcher")
func launchApp(_ identity: LauncherIdentity? = expectedLauncher, ended: Bool = false) -> NSRunningApplication {
    let result = NSRunningApplication(); result.launchRecord = identity; result.ended = ended
    result.processIdentifier = identity?.pid ?? -1
    result.bundleURL = identity.map { URL(fileURLWithPath: $0.bundle) }
    result.executableURL = identity.map { URL(fileURLWithPath: $0.executable) }
    result.bundleIdentifier = identity?.identifier
    // No live libproc/browser identity exists for a short-lived launcher.
    result.record = nil
    return result
}
func observer(_ previous: [NSRunningApplication] = []) -> LauncherHandoff {
    LauncherHandoff(deadline: clock + 15, bundle: expectedLauncher.bundle,
        executable: expectedLauncher.executable, identifier: expectedLauncher.identifier, previous: previous)
}
let noCallback = observer()
let initiallyPending = try noCallback.observe()
check(!initiallyPending, "missing callback became successful")
clock += 15
refuses("missing callback deadline", { _ = try noCallback.observe() })
for (candidate, error) in [(launchApp(), true), (nil, false), (launchApp(nil), false)] {
    let item = observer(); item.complete(candidate, errorPresent: error)
    refuses("invalid callback", { _ = try item.observe() })
}
for invalid in [
    LauncherIdentity(pid: 0, bundle: expectedLauncher.bundle, executable: expectedLauncher.executable, identifier: expectedLauncher.identifier),
    LauncherIdentity(pid: 51, bundle: "/Other.app", executable: expectedLauncher.executable, identifier: expectedLauncher.identifier),
    LauncherIdentity(pid: 51, bundle: expectedLauncher.bundle, executable: "/Other", identifier: expectedLauncher.identifier),
    LauncherIdentity(pid: 51, bundle: expectedLauncher.bundle, executable: expectedLauncher.executable, identifier: "other")
] {
    let item = observer(); let candidate = launchApp(invalid, ended: true)
    item.complete(candidate, errorPresent: false)
    refuses("foreign already-terminated launcher", { _ = try item.observe() })
    check(candidate.quitCalls == 0, "unowned launcher was touched")
}
let previousLauncher = launchApp(ended: true)
let reused = observer([previousLauncher]); reused.complete(previousLauncher, errorPresent: false)
refuses("preexisting API object", { _ = try reused.observe() })
let shortLived = launchApp(ended: true)
let fast = observer(); fast.complete(shortLived, errorPresent: false)
let fastPassed = try fast.observe()
check(fastPassed && fast.handoffObserved && shortLived.quitCalls == 0, "valid short-lived launcher required live process metadata")
clock += 20
let stillPassed = try fast.observe()
check(stillPassed, "timely observed handoff expired during the separate browser startup bound")
let running = launchApp(); let eventual = observer(); eventual.complete(running, errorPresent: false)
let pending = try eventual.observe()
check(!pending, "launch callback was confused with completed existing-client handoff")
clock += 2; running.ended = true
let handedOff = try eventual.observe()
check(handedOff, "timely launcher exit not observed")
let late = observer(); clock += 15; late.complete(launchApp(ended: true), errorPresent: false)
refuses("late callback despite prior app exit", { _ = try late.observe() })
let lingering = launchApp(); let timedOut = observer(); timedOut.complete(lingering, errorPresent: false)
clock += 15; lingering.ended = true
refuses("launcher exited only at deadline", { _ = try timedOut.observe() })
let duplicate = observer(); duplicate.complete(launchApp(ended: true), errorPresent: false)
duplicate.complete(launchApp(ended: true), errorPresent: false)
refuses("duplicate completion", { _ = try duplicate.observe() })
let slowIdentity = observer(); launcherIdentityDelay = 15
slowIdentity.complete(launchApp(ended: true), errorPresent: false)
launcherIdentityDelay = 0
refuses("callback identity read crossed deadline", { _ = try slowIdentity.observe() })
let slowCallbackApp = launchApp(ended: true); slowCallbackApp.terminationReadDelay = 15
let slowCallback = observer(); slowCallback.complete(slowCallbackApp, errorPresent: false)
refuses("callback termination read crossed deadline", { _ = try slowCallback.observe() })
let slowObservedApp = launchApp(); let slowObserved = observer()
slowObserved.complete(slowObservedApp, errorPresent: false)
slowObservedApp.ended = true; slowObservedApp.terminationReadDelay = 15
refuses("handoff observation crossed deadline", { _ = try slowObserved.observe() })
let terminal = launchApp(nil, ended: true); let terminalResult = observer()
terminalResult.complete(terminal, errorPresent: false)
let terminalPassed = try terminalResult.observe()
check(terminalPassed && terminalResult.identityAuthority == "successful_terminal_callback"
      && terminal.quitCalls == 0, "exact terminal sentinel was not accepted without signalling")
check(fast.identityAuthority == "exact_application_metadata", "ordinary path lost strict metadata authority")
for mutate in [
    { (app: NSRunningApplication) in app.ended = false },
    { (app: NSRunningApplication) in app.processIdentifier = 0 },
    { (app: NSRunningApplication) in app.processIdentifier = 51 },
    { (app: NSRunningApplication) in app.bundleURL = URL(fileURLWithPath: "/Other.app") },
    { (app: NSRunningApplication) in app.executableURL = URL(fileURLWithPath: "/Other") },
    { (app: NSRunningApplication) in app.bundleIdentifier = "other" }
] {
    let candidate = launchApp(nil, ended: true); mutate(candidate)
    let item = observer(); item.complete(candidate, errorPresent: false)
    refuses("partial/live/foreign terminal state", { _ = try item.observe() })
    check(candidate.quitCalls == 0 && item.identityAuthority == nil, "invalid terminal state gained authority")
}
let oldTerminal = launchApp(nil, ended: true); let oldTerminalResult = observer([oldTerminal])
oldTerminalResult.complete(oldTerminal, errorPresent: false)
refuses("preexisting terminal object", { _ = try oldTerminalResult.observe() })
let errorTerminal = observer(); errorTerminal.complete(launchApp(nil, ended: true), errorPresent: true)
refuses("errored terminal callback", { _ = try errorTerminal.observe() })
let lateTerminal = observer(); clock += 15
lateTerminal.complete(launchApp(nil, ended: true), errorPresent: false)
refuses("late terminal callback", { _ = try lateTerminal.observe() })
let slowTerminalApp = launchApp(nil, ended: true); slowTerminalApp.terminationReadDelay = 15
let slowTerminal = observer(); slowTerminal.complete(slowTerminalApp, errorPresent: false)
refuses("terminal sentinel read crossed deadline", { _ = try slowTerminal.observe() })
print("browser ownership and launcher callback/lifetime: \(checks) assertions PASS")
'''
        (directory / "fixture.swift").write_text(fixture + browser_core + terminal_adapter + cases, encoding="utf-8")
        subprocess.run(["/usr/bin/xcrun", "swiftc", "-module-cache-path", str(directory / "modules"),
                        str(directory / "fixture.swift"), "-o", str(directory / "fixture")], check=True)
        subprocess.run([str(directory / "fixture")], check=True, timeout=10)

require("passwordless sudo" not in SMOKE, "obsolete passwordless-sudo contract remains")
require(
    'proxies[@"ProxyAutoConfigEnable"] = [NSNumber numberWithInt:' in ROUTING_MUTATOR
    and 'proxies[@"ProxyAutoConfigEnable"] = @(' not in ROUTING_MUTATOR,
    "routing mutator does not persist CFNetwork-compatible numeric PAC enable flags",
)
for lifecycle_script_name, lifecycle_script in (
    ("preinstall", PREINSTALL),
    ("postinstall", POSTINSTALL),
    ("uninstaller", UNINSTALL),
):
    require(
        'ps -p "$1" -o comm=' in lifecycle_script
        and '/usr/sbin/lsof -a -p "$1" -d txt' not in lifecycle_script,
        f"{lifecycle_script_name} identifies executables from unstable lsof txt mappings",
    )
require(
    '"/bin/ps", "-p", pidText, "-o", "comm="' in INSTALL_TRANSACTION
    and '"/usr/sbin/lsof", "-a", "-p", pidText, "-d", "txt"' not in INSTALL_TRANSACTION,
    "receipt reconciler identifies executables from unstable lsof txt mappings",
)
payload_version_probe = (
    'reported_version="$("$install_dir/wcf-client" --version 2>/dev/null)"'
)
require(
    payload_version_probe in BUILD_PACKAGE
    and '"$binary" --version' not in BUILD_PACKAGE,
    "package builder does not validate the exact staged payload version",
)
require(
    BUILD_PACKAGE.index(
        'codesign --verify --strict --verbose=2 "$install_dir/wcf-client"'
    )
    < BUILD_PACKAGE.index(payload_version_probe),
    "package builder executes the lipo-merged client before restoring its signature",
)
require("pre-authorized non-interactive sudo" in SMOKE, "pre-authorized sudo contract is absent")
require("/usr/bin/sudo -n /usr/bin/true" in SMOKE,
        "initial non-interactive sudo proof is absent")
require(SMOKE.index("/usr/bin/sudo -n /usr/bin/true") < SMOKE.index("start_sudo_keepalive\n"),
        "sudo keepalive starts before initial authorization proof")
require('stop_sudo_keepalive\n  if ((upstream_fixture_trust_owned == 0)); then\n    rm -rf "$work_dir"' in SMOKE,
        "cleanup does not stop the tracked sudo keepalive")
# Run the exact embedded keepalive against an authorization boundary, without
# real sudo or a 20-second wait. A command-scoped grant must work even though
# validation-only sudo is denied; denial and timeout must retain the marker.
keepalive = (
    SMOKE.split("start_sudo_keepalive() {", 1)[1]
    .split("<<'PY' &\n", 1)[1].split("\nPY\n", 1)[0]
)
with tempfile.TemporaryDirectory(prefix="wcf-keepalive-") as temporary:
    for outcome in ("allowed", "denied", "timeout"):
        marker = pathlib.Path(temporary) / outcome
        namespace = {}
        calls = []

        def authorize(argv, **kwargs):
            calls.append((argv, kwargs))
            namespace["stopping"] = True  # Finish after this one iteration.
            if outcome == "timeout":
                raise subprocess.TimeoutExpired(argv, kwargs["timeout"])
            permitted = outcome == "allowed" and argv == ["sudo-fixture", "-n", "/usr/bin/true"]
            return subprocess.CompletedProcess(argv, 0 if permitted else 1)

        with mock.patch("sys.argv", ["keepalive", "1", "sudo-fixture", str(marker)]), \
                mock.patch("time.sleep"), mock.patch("signal.signal"), \
                mock.patch("os.kill"), mock.patch("subprocess.run", side_effect=authorize):
            try:
                exec(compile(keepalive, "production-sudo-keepalive", "exec"), namespace)
                exit_status = 0
            except SystemExit as error:
                exit_status = error.code
        require(len(calls) == 1 and calls[0][1]["stdin"] == subprocess.DEVNULL
                and calls[0][1]["timeout"] == 10, "keepalive lost its noninteractive bound")
        require((exit_status == 0 and not marker.exists()) if outcome == "allowed"
                else (exit_status == 1 and marker.is_file()),
                f"keepalive mishandled {outcome} authorization")
require(re.search(r"(?m)(?<![/\\w])sudo -n", SMOKE) is None and
        "$(command -v sudo)" not in SMOKE,
        "native smoke retains a PATH-resolved privileged sudo invocation")
for pinned_privileged_boundary in (
    "/usr/bin/sudo -n /usr/sbin/installer",
    "/usr/bin/sudo -n /usr/bin/codesign",
    "/usr/bin/sudo -n /usr/bin/shasum",
    "/usr/bin/sudo -n /bin/kill",
    "/usr/bin/sudo -n /usr/bin/python3",
    '("/usr/bin/sudo", "-n") + args',
    '("/usr/sbin/networksetup", "-setautoproxystate"',
    "/usr/bin/python3 \"$watchdog\"",
    "--networksetup /usr/sbin/networksetup",
    "--launchctl /bin/launchctl",
    "--sudo /usr/bin/sudo",
):
    require(pinned_privileged_boundary in SMOKE,
            f"native smoke omits pinned privilege boundary {pinned_privileged_boundary!r}")

require('sudo -n cp "$hosts_before" /etc/hosts' not in SMOKE,
        "whole-file /etc/hosts restore remains")
require("hosts.candidate" not in SMOKE, "whole-file /etc/hosts candidate remains")
require('"$hosts_helper" add --path /etc/hosts' in SMOKE,
        "owned /etc/hosts add operation is absent")
require('"$hosts_helper" remove --path /etc/hosts' in SMOKE,
        "owned /etc/hosts remove operation is absent")

active = SMOKE.index("Invoking the packaged uninstaller from fully active enforcement")
invoke = SMOKE.index('"$installed_uninstall_link"', active)
finish = SMOKE.index("finish_routing_watchdog final-safe", invoke)
require(active < invoke < finish, "packaged uninstall is not completed under the active watchdog")
require("same-version package reinstall stability (this is not upgrade evidence)" in SMOKE,
        "same-version reinstall is mislabeled as upgrade evidence")
require("same_package_reinstall_restart" not in SMOKE,
        "legacy ambiguous reinstall evidence label remains")
initial_gateway_policy_start = SMOKE.index("initial_gateway_policy_ready()")
initial_gateway_policy_end = SMOKE.index("\n}\n", initial_gateway_policy_start)
initial_gateway_policy = SMOKE[
    initial_gateway_policy_start:initial_gateway_policy_end
]
for initial_gateway_check in (
    'dashboard_status || return 1',
    's["version"] == sys.argv[2] and s["policy_source"] == "gateway"',
    's["policy_sync_ready"] and s["enforcement_on"]',
    's["tls_inspect"] and not s["tls_trusted"] and not s["system_proxy_set"]',
    'not s["enforcement_ready"] and not s["routing_partial"]',
    'not s["tls_trust_cleanup_required"] and s["routing_state"] == "inactive"',
):
    require(
        initial_gateway_check in initial_gateway_policy,
        f"initial LaunchAgent policy wait omits {initial_gateway_check!r}",
    )
require(
    "wait_for_initial_gateway_policy()" in SMOKE and
    "until initial_gateway_policy_ready; do" in SMOKE and
    "local deadline=$((SECONDS + 45))" in SMOKE and
    "wait_for_initial_gateway_policy ||" in SMOKE,
    "initial LaunchAgent policy wait accepts a ready persisted policy before gateway sync",
)
require(
    "retain_initial_gateway_policy_failure" in SMOKE and
    "initial-gateway-policy-failure.json" in SMOKE and
    '"tls_trust_state", "tls_trust_cleanup_required"' in SMOKE,
    "initial LaunchAgent policy failure does not retain a sanitized status snapshot",
)
enrollment_helper_invocation = '\n"$dashboard_enrollment_helper" \\\n'
require(SMOKE.count(enrollment_helper_invocation) == 1,
        "installed enrollment helper invocation is missing or ambiguous")
enrollment_helper_call = SMOKE.index(enrollment_helper_invocation)
post_enrollment_disable = SMOKE.index(
    """dashboard_post '/api/proxy-env' '{"enable":false}'""",
    enrollment_helper_call,
)
enrollment_client_kill = SMOKE.index('kill "$enrollment_pid"', post_enrollment_disable)
require(
    "--visible-browser" in SMOKE[enrollment_helper_call:post_enrollment_disable],
    "installed enrollment does not exercise the dedicated QA desktop browser",
)
require(
    enrollment_helper_call < post_enrollment_disable < enrollment_client_kill and
    "post-enrollment routing and trust cleanup" in SMOKE and
    "macos_post_enrollment_routing_cleanup_v1" in SMOKE,
    "one-time enrollment client can exit before explicit routing/trust cleanup",
)
require(
    "macos_installed_dashboard_enrollment_v2" in SMOKE and
    '"enrollment_post_completed": True' in SMOKE,
    "installed dashboard enrollment evidence omits POST completion",
)
for enrollment_completion_proof in (
    "!connect.hasAttribute('aria-busy')",
    "section.style.display === 'none'",
    "document.querySelector('#orgMsg .msg.ok')",
    "value.get(\"enrollment_post_completed\")",
    "macos_installed_dashboard_enrollment_v2",
):
    require(
        enrollment_completion_proof in DASHBOARD_ENROLLMENT,
        f"dashboard enrollment helper omits completion proof {enrollment_completion_proof!r}",
    )
require("--proxy-env-probe" in SMOKE and "launchctl getenv NO_PROXY" in SMOKE,
        "watchdog/host NO_PROXY protection is absent")
require("preserve_client_recovery=1" in SMOKE,
        "cleanup failure does not enter recovery-preservation mode")
require("((preserve_client_recovery == 0))" in SMOKE,
        "package/profile deletion is not gated by cleanup success")
cleanup_call = SMOKE.index('"$installed_binary" --uninstall-cleanup')
preserve_after_cleanup = SMOKE.index("preserve_client_recovery=1", cleanup_call)
broker_recovery = SMOKE.index('"$installed_binary" --darwin-routing-broker-recover', cleanup_call)
packaged_uninstall = SMOKE.index('"$installed_uninstaller" >/dev/null 2>&1', cleanup_call)
require(cleanup_call < preserve_after_cleanup < broker_recovery < packaged_uninstall,
        "cleanup does not preserve recovery assets before invoking the packaged uninstaller")
require('if ((preserve_client_recovery == 0)) && [[ -x "$installed_uninstaller" ]]' in SMOKE,
        "packaged uninstaller is not gated on successful product cleanup")
for forbidden in (
    'sudo -n rm -f "$installed_link"',
    'sudo -n rm -f "$installed_uninstall_link"',
    'sudo -n rm -f "$installed_binary"',
    'sudo -n rm -rf "$install_dir"',
    'sudo -n /usr/sbin/pkgutil --forget "$package_id"',
):
    require(forbidden not in SMOKE,
            f"native smoke bypasses the packaged uninstaller with {forbidden!r}")
require("installed_uninstall_recovery=" in SMOKE and
        "pre-existing WCF uninstall recovery marker exists" in SMOKE,
        "native smoke does not fail closed on a retained uninstall recovery marker")
for lifecycle_path in (
    "/private/var/db/ai.webcook.wcf-client.install-transaction",
    "/private/var/db/ai.webcook.wcf-client.install-request",
):
    require(lifecycle_path in SMOKE,
            f"native smoke omits lifecycle path {lifecycle_path!r}")
require("capture_install_transaction()" in SMOKE and
        "macos_package_lifecycle_transaction_v1" in SMOKE and
        '[[ "$marker_name" =~ ^[0-9a-f]{32}\\.marker$ ]]' in SMOKE,
        "native smoke does not capture canonical sanitized lifecycle evidence")
require(SMOKE.count("install_exact_package_with_lifecycle_evidence \\\n") == 3 and
        SMOKE.count('/usr/bin/sudo -n /usr/sbin/installer -verboseR -dumplog') == 1,
        "package installs do not all use the lifecycle evidence boundary")
for immutable_stage_boundary in (
    "assert_source_checkout_exact",
    '/usr/bin/git -C "$repo_root" show "$source_commit:$dependency"',
    "/private/var/tmp/wcf-macos-smoke.XXXXXX",
    "stage_root_file",
    "create_root_stage",
    "remove_root_stage",
    'root_package="$(stage_root_file "$package" candidate.pkg 0444',
    'hosts_helper="$(stage_root_file "$hosts_helper" hosts-helper.py 0500',
    'upstream_helper="$(stage_root_file "$upstream_helper" upstream-helper.py 0500',
    'watchdog="$(stage_root_file "$watchdog" routing-watchdog.py 0555',
    'root_source_helper="$(stage_root_file "$root_source_helper" root-source-stage.py 0500',
    '/bin/chmod -N "$root_stage_dir"',
    '/bin/chmod -N "$destination"',
    '/bin/ls -lde -- "$path"',
    '"extended_acl_absent": True',
    '"verified_use_toctou_closed": True',
    "package installation attempted outside the immutable root stage",
    '"$evidence_dir/root-stage.json" "$evidence_dir/root-upstream-stage.json"',
    'root_stage = json.load(open(sys.argv[27]',
    '"immutable_root_stage_qualified": True',
):
    require(immutable_stage_boundary in SMOKE,
            f"native smoke omits immutable root stage {immutable_stage_boundary!r}")
require('/usr/sbin/installer -verboseR -dumplog' in SMOKE and
        '-pkg "$root_package" -target / >"$installer_log" 2>&1' in SMOKE and
        'system_installer_log="$evidence_dir/installer-system-$operation.log"' in SMOKE and
        '/var/log/install.log' in SMOKE and
        'install_log_delta > 1048576' in SMOKE,
        "native smoke does not retain bounded package-script diagnostics on Installer failure")
require(SMOKE.index("create_root_stage\n") < SMOKE.index("pkgutil --expand-full \"$package\"") and
        SMOKE.index("remove_root_stage >/dev/null 2>&1") < SMOKE.index("stop_sudo_keepalive\n"),
        "native smoke does not stage before validation/use or clean the stage while sudo is live")
require('source_hosts_sha256="$commit_hosts_helper_sha256"' in SMOKE and
        'source_upstream_sha256="$commit_upstream_helper_sha256"' in SMOKE and
        'source_watchdog_sha256="$commit_watchdog_sha256"' in SMOKE and
        'source_root_helper_sha256="$commit_root_source_helper_sha256"' in SMOKE and
        'source_hosts_sha256="$(/usr/bin/shasum' not in SMOKE and
        'root-staged package hash changed before installation' in SMOKE,
        "root-stage helper/package expectations are not commit/hash bound")
for committed_source_boundary in (
    'invoked_smoke_source="${BASH_SOURCE[0]}"',
    'running_smoke_source="$(canonical_path "$invoked_smoke_source")"',
    '"$running_smoke_source" == "$script_dir/macos-client-smoke.sh"',
    '/usr/bin/git -C "$repo_root" archive --format=tar',
    '/usr/bin/git get-tar-commit-id <"$archive_source"',
    '/usr/bin/sudo -n /usr/bin/python3 -I "$root_source_helper"',
    '"qualification_contract": "macos_committed_source_tree_v1"',
    'root_source_dir="$root_stage_dir/source"',
    '/bin/chmod -RN "$root_source_dir"',
    'assert_root_source_identity',
    '"source_tree_device": source_dev',
    '"source_tree_inode": source_ino',
    '"source_root_extended_acl_absent": True',
    'traffic_helper="$root_source_dir/scripts/qa/linux-client-traffic.py"',
    'extension_smoke_helper="$root_source_dir/scripts/qa/linux-extension-native-smoke.sh"',
    'extension_cdp_helper="$root_source_dir/scripts/qa/linux-extension-cdp.py"',
    'corpus="$root_source_dir/internal/detection/rules/builtin/testdata/managed-rule-corpus.json"',
    '"GOTOOLCHAIN=$source_go_toolchain"',
    "'GOENV=off'",
    "'GOWORK=off'",
    "'GOFLAGS=-mod=readonly'",
    "source_go_version\" == '1.26.11'",
    'cd "$root_source_dir"',
    'build -buildvcs=false -trimpath',
    'enrollment-smoke-gateway 0555',
    'assert_root_gateway_identity',
    '"qualification_contract": "macos_committed_source_gateway_v1"',
    'committed_source = json.load(open(sys.argv[29]',
    '"immutable_committed_source_tree_qualified": True',
):
    require(committed_source_boundary in SMOKE,
            f"native smoke omits committed source boundary {committed_source_boundary!r}")
root_source_helper_resolution = SMOKE.index(
    'root_source_helper="$script_dir/macos-root-source-stage.py"'
)
root_stage_function_boundary = SMOKE.index(
    "\nassert_root_stage_identity() {", root_source_helper_resolution
)
require('root_source_helper=""' not in
        SMOKE[root_source_helper_resolution:root_stage_function_boundary],
        "native smoke clears the committed-source helper before protected staging")
require('(cd "$repo_root" && go build' not in SMOKE and
        SMOKE.count("assert_root_gateway_identity ||") == 2 and
        SMOKE.count("assert_running_smoke_source_exact ||") >= 7,
        "mutable source or gateway execution remains in native qualification")
for extractor_boundary in (
    "archive.pax_headers.get(\"comment\") != source_commit",
    'args.archive != args.stage + "/source.tar"',
    'args.destination != args.stage + "/source"',
    "member.isdir() or member.isreg()",
    "source archive contains a non-file object",
    "root_owned_read_only_tree",
    "source_inventory_sha256",
    '"source_tree_device": str(landed.st_dev)',
    '"source_tree_inode": str(landed.st_ino)',
):
    require(extractor_boundary in ROOT_SOURCE_STAGE,
            f"root source extractor omits {extractor_boundary!r}")
extractor_base = [
    "python3", str(ROOT / "scripts/qa/macos-root-source-stage.py"),
    "--expected-archive-sha256", "0" * 64,
    "--source-commit", "0" * 40,
    "--stage", "/private/var/tmp/wcf-macos-smoke.ABCDEF",
    "--stage-dev", "1", "--stage-ino", "1",
]
for extra_args, expected_error in (
    (["--archive", "/private/var/tmp/wcf-macos-smoke.ABCDEF/not-source.tar",
      "--destination", "/private/var/tmp/wcf-macos-smoke.ABCDEF/source"],
     "source archive is outside the exact root stage"),
    (["--archive", "/private/var/tmp/wcf-macos-smoke.ABCDEF/source.tar",
      "--destination", "/private/var/tmp/wcf-macos-smoke.ABCDEF/not-source"],
     "source destination is outside the exact root stage"),
):
    result = subprocess.run(extractor_base + extra_args, text=True, capture_output=True,
                            check=False)
    require(result.returncode != 0 and expected_error in result.stderr,
            f"root source extractor does not reject {expected_error!r}")
require("assert_reconciled_install_transaction" in SMOKE and
        "package_lifecycle_receipt_reconciliation_verified" in SMOKE,
        "native smoke does not prove broker receipt reconciliation")
require("remove_empty_install_transaction_root() {" in SMOKE and
        'stat -f \'%u:%Lp\' "$install_transaction_root"' in SMOKE and
        'find "$install_transaction_root"' in SMOKE and
        '-mindepth 1 -maxdepth 1 -print -quit' in SMOKE and
        '/bin/rmdir "$install_transaction_root"' in SMOKE,
        "native smoke does not safely remove its empty lifecycle root")
require('len(payload) > 4096 or b"\\x00" in payload or b"\\r" in payload' in SMOKE and
        'item.get(key) != value for key, value in expected_candidate.items()' in SMOKE and
        '"fresh", "package_with_broker", "package_with_broker"' in SMOKE,
        "native smoke does not bind canonical lifecycle evidence to the exact package sequence")
lifecycle_cleanup = SMOKE.index("if install_lifecycle_recovery_present; then")
product_cleanup = SMOKE.index('"$installed_binary" --remove', lifecycle_cleanup)
require(lifecycle_cleanup < product_cleanup and
        "retained the package lifecycle transaction" in SMOKE[lifecycle_cleanup:product_cleanup],
        "cleanup does not preserve an incomplete package lifecycle before product mutation")
require("packaged uninstall retained the lifecycle transaction root" in SMOKE and
        "packaged uninstall retained a protected install owner request" in SMOKE,
        "native smoke does not require lifecycle cleanup after uninstall")

broker_crash_start = SMOKE.index(
    "Proving root broker crash recovery from an active durable PAC journal"
)
broker_crash_end = SMOKE.index(
    "Proving LaunchAgent restart, offline LKG enforcement, recovery, and package upgrade restart",
    broker_crash_start,
)
broker_crash = SMOKE[broker_crash_start:broker_crash_end]
require('sudo -n /bin/launchctl kill SIGKILL "$broker_target"' in broker_crash,
        "broker crash injection is not bound to the exact launchd service")
require("sudo -n kill -KILL" not in broker_crash,
        "broker crash injection retains a privileged PID-reuse race")
require("automatic client restart after broker crash" in broker_crash and
        "routing reacquisition after broker crash" in broker_crash,
        "broker loss does not require automatic client restart and routing reacquisition")
for durable_check in (
    '[[ "$(launchagent_pid)" == "$client_after_broker_crash" ]]',
    '[[ "$(broker_pid)" == "$broker_after_crash" ]]',
    "broker_ready ||",
    "broker_journal_present ||",
    "remote_policy_ready ||",
):
    require(durable_check in broker_crash,
            f"broker recovery dwell omits {durable_check!r}")
require("--dump-dom https://claude.ai/routing-broker-auto-recovery" in broker_crash,
        "broker recovery does not exercise native Chrome/PAC traffic")
require('curl --proxy "$proxy_url"' not in broker_crash,
        "broker recovery traffic bypasses native PAC routing with an explicit proxy")
require('"native_pac_routed_chrome": True' in broker_crash and
        '"broker_loss_native_pac_traffic_verified": True' in SMOKE,
        "native PAC broker-recovery evidence is not bound into the final result")
for activity_check in (
    'event.get("usage_schema_version") != 2',
    '"application_id": "claude"',
    '"application_disposition": "monitor"',
    'for field in ("host", "path", "status_code", "provider", "verdict", "matched_rules",',
    'event.get("evidence_proof") != proof',
    'event.get("user_prompt", "")',
    'event.get("ai_response", "")',
):
    require(activity_check in broker_crash,
            f"broker-recovery Activity proof omits {activity_check!r}")
require('local.get("method") != "POST"' in broker_crash and
        '"native_generation_verified": True' in broker_crash and
        'probe_hits[0].get("body_sha256") != hashlib.sha256(payload).hexdigest()' in broker_crash and
        '"page_gateway_activity_absence_verified": True' in broker_crash,
        "broker recovery confuses browser page visits with a native AI generation")
require("broker_active_journal_sha256" in broker_crash and
        '"$broker_journal_after_sha256" != "$broker_journal_before_sha256"' in broker_crash and
        '"fresh_journal_verified": True' in broker_crash and
        '"broker_loss_fresh_journal_verified": True' in SMOKE,
        "broker recovery does not prove and bind a fresh active protected journal")
require("stability_deadline = time.monotonic() + 6" in broker_crash and
        "Activity was not exact-once after retry dwell" in broker_crash and
        '"activity_exact_once_dwell_seconds": 6' in broker_crash and
        '"post_retry_window_exact_once_verified": True' in broker_crash and
        'broker_recovery.get("post_retry_window_exact_once_verified") is not True' in SMOKE,
        "broker recovery can claim exact-once Activity before the retry window closes")
require("--max-time 1440" in SMOKE,
        "dashboard mutation client can abandon valid sequential five-minute Keychain operations")
dashboard_post = SMOKE[SMOKE.index("dashboard_post() {"):SMOKE.index(
    "Validating pristine disposable host and exact package"
)]
dashboard_failure = dashboard_post[dashboard_post.index("  else\n"):dashboard_post.index("  fi\n", dashboard_post.index("  else\n"))]
require("dashboard_mutation_inflight=1" in dashboard_post and
        "dashboard_mutation_inflight=0" in dashboard_post,
        "dashboard mutation does not track whether its handler completion is proven")
require("dashboard_mutation_inflight=0" not in dashboard_failure and
        "server completion is unproven; retaining installed recovery assets" in dashboard_failure,
        "dashboard transport failure can incorrectly authorize destructive cleanup")
require(
    "local routing_retry_deadline=$((SECONDS + 45))" in dashboard_post
    and "[[ \"$code\" == \"409\" ]]" in dashboard_post
    and "dashboard_response_code_is 'routing_operation_in_progress'" in dashboard_post
    and "SECONDS >= routing_retry_deadline" in dashboard_post
    and "dashboard mutation $path timed out waiting for the startup routing operation" in dashboard_post,
    "dashboard mutation does not narrowly bound the startup-operation retry",
)
require(
    "retain_dashboard_mutation_failure" in SMOKE
    and "macos_dashboard_mutation_failure_v1" in SMOKE
    and "dashboard-mutation-failure.json" in SMOKE
    and "returned non-retryable HTTP" in dashboard_post,
    "dashboard mutation failures do not retain sanitized fail-closed diagnostics",
)
require('local preserve_client_recovery="$dashboard_mutation_inflight"' in SMOKE and
        "destructive product cleanup is disabled" in SMOKE and
        "retaining installed recovery assets" in SMOKE,
        "unproven dashboard mutation can race destructive EXIT cleanup")
# Execute the real shell functions against a loopback HTTP server. Status is
# deliberately unavailable; CSRF seeding must not depend on native inspections.
def exercise_dashboard_csrf_seed(mode):
    gets, posts = [], []

    class Dashboard(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def respond(self, code, payload, cookie=None):
            body = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            if cookie is not None:
                self.send_header("Set-Cookie", f"wcf_csrf={cookie}; Path=/; SameSite=Strict")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            gets.append(self.path)
            if self.path != "/api/health":
                self.respond(503, {"error": "native status inspection unavailable"})
            elif mode == "health-error":
                self.respond(503, {"error": "fixture-response-secret"})
            elif mode == "health-transport":
                self.close_connection = True
            else:
                cookie = None if mode == "no-cookie" else f"fixture-csrf-{len(gets)}"
                self.respond(200, {"status": "ok"}, cookie)

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            token = f"fixture-csrf-{len(gets)}"
            valid = (self.path == "/api/proxy-env" and json.loads(body) == {"enable": False}
                     and self.headers.get("X-WCF-CSRF") == token
                     and f"wcf_csrf={token}" in self.headers.get("Cookie", ""))
            posts.append(valid)
            if not valid:
                self.respond(403, {"code": "invalid_csrf"})
            elif mode == "routing-busy" and len(posts) == 1:
                self.respond(409, {"code": "routing_operation_in_progress"})
            elif mode == "wrong-conflict":
                self.respond(409, {"code": "different_conflict", "error": "fixture-response-secret"})
            else:
                self.respond(200, {"ok": True})

    status_function = SMOKE[SMOKE.index("dashboard_status() {"):
                            SMOKE.index("dashboard_unavailable() {")]
    mutation_functions = SMOKE[SMOKE.index("dashboard_response_code_is() {"):
                               SMOKE.index("reset_managed_preferences_client_phase() {")]
    with tempfile.TemporaryDirectory(prefix="wcf-csrf-health-") as temporary:
        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Dashboard) as server:
            thread = threading.Thread(target=server.serve_forever,
                                      kwargs={"poll_interval": 0.05}, daemon=True)
            thread.start()
            script = """set -Eeuo pipefail
work_dir=$1
evidence_dir=$1
cookie_jar=$1/cookies
dashboard_url=$2
dashboard_mutation_inflight=0
die() { printf '%s\\n' "$*" >&2; exit 1; }
""" + status_function + mutation_functions + """
dashboard_post '/api/proxy-env' '{"enable":false}'
printf 'POST_COMPLETED\\n'
"""
            try:
                result = subprocess.run(
                    ["/bin/bash", "-s", "--", temporary,
                     f"http://127.0.0.1:{server.server_port}"], input=script,
                    text=True, capture_output=True, timeout=15,
                    env={"PATH": os.pathsep.join([str(pathlib.Path(sys.executable).parent),
                                                 "/usr/bin", "/bin"]),
                         "HOME": temporary, "LANG": "C", "LC_ALL": "C"})
            finally:
                server.shutdown()
                thread.join(timeout=2)
            require(not thread.is_alive(), "CSRF fixture server did not stop")
        failure_path = pathlib.Path(temporary) / "dashboard-mutation-failure.json"
        retained = json.loads(failure_path.read_text()) if failure_path.exists() else None
    expected_posts = 2 if mode == "routing-busy" else 1 if mode in ("healthy", "wrong-conflict") else 0
    success = mode in ("healthy", "routing-busy")
    passed = (gets == ["/api/health"] * max(1, expected_posts)
              and posts == [True] * expected_posts
              and (result.returncode == 0) == success
              and ("POST_COMPLETED" in result.stdout) == success)
    if mode == "health-error":
        passed = passed and "curl status 22" in result.stderr and "HTTP 503" in result.stderr
    if mode == "health-transport":
        passed = passed and re.search(r"curl status [1-9][0-9]*", result.stderr) is not None and "HTTP 000" in result.stderr
    if mode == "no-cookie":
        passed = passed and "dashboard did not issue a CSRF cookie" in result.stderr
    if mode == "wrong-conflict":
        passed = passed and retained is not None and retained["attempts"] == 1 and retained["response"]["code"] == "different_conflict"
    else:
        passed = passed and retained is None
    passed = passed and all(secret not in result.stdout + result.stderr + json.dumps(retained)
                            for secret in ("fixture-response-secret", "fixture-csrf-"))
    print(f"dashboard CSRF health {mode}: {'PASS' if passed else 'FAIL'} "
          f"exit={result.returncode} GET={gets} POST_count={len(posts)}")
    return passed


csrf_cases = [exercise_dashboard_csrf_seed(mode) for mode in (
    "healthy", "health-error", "health-transport", "no-cookie", "routing-busy", "wrong-conflict")]
require(all(csrf_cases), "dashboard CSRF health behavior failed")


for managed_gate in (
    "Qualifying the fixed root-managed preferences domain through the installed LaunchAgent",
    "create_managed_preferences_fixture 0644 full",
    "create_managed_preferences_fixture 0666 full",
    "create_managed_preferences_fixture 0600 tenant-only",
    "create_managed_preferences_fixture 0600 app-only",
    "create_managed_preferences_fixture 0600 malformed-xml",
    "create_managed_preferences_fixture 0600 unknown-key",
    "create_managed_preferences_fixture 0600 type-confused",
    'sudo -n /bin/chmod +a "$managed_acl_entry" "$managed_preferences_path"',
    "qualify_managed_preferences_partial_provenance_phase matching-tenant",
    "qualify_managed_preferences_partial_provenance_phase matching-app",
    "qualify_managed_preferences_partial_provenance_phase foreign-tenant",
    "qualify_managed_preferences_partial_provenance_phase foreign-app",
    "qualify_managed_preferences_partial_provenance_phase credential-partial",
    "qualify_managed_preferences_safe_variant update-only update-only disabled",
    "qualify_managed_preferences_explicit_mode_phase guest",
    "qualify_managed_preferences_explicit_mode_phase selfserve",
    "qualify_managed_preferences_safe_variant binary binary-full disabled",
    "qualify_managed_preferences_safe_variant integer-zero integer-zero-full disabled",
    "qualify_managed_preferences_safe_variant allow-true-permit allow-true-full enabled",
    "qualify_managed_preferences_safe_variant allow-one-permit allow-one-full enabled",
    "qualify_managed_preferences_safe_variant allow-true-retain allow-true-full disabled",
    "qualify_managed_preferences_safe_variant allow-one-retain allow-one-full disabled",
    "managed_preferences_ignored",
    "managed_log_event_count_greater_than managed_preferences_ignored",
    "update_check_disabled",
    "update_check_enabled",
    "managed_log_event_count_greater_than update_check_disabled",
    "managed_log_event_count_delta_is",
    "valid managed-preferences LaunchAgent restart",
    '"managed_preferences_native_qualified": True',
):
    require(managed_gate in SMOKE,
            f"native managed-preferences qualification omits {managed_gate!r}")
require('rm -rf -- "$wcf_dir"' in SMOKE and
        "managed_preferences_creation_inflight=1" in SMOKE and
        "interrupted_prefix" not in SMOKE and
        "managed preferences fixture changed while reading" in SMOKE and
        "refusing to remove a changed managed preferences fixture" in SMOKE and
        'managed_preferences_dev=""' in SMOKE and
        'managed_preferences_ino=""' in SMOKE and
        'managed_preferences_dir_dev=""' in SMOKE and
        'managed_preferences_dir_ino=""' in SMOKE and
        "refusing to remove a replaced managed preferences directory" in SMOKE,
        "managed-preferences fixture cleanup is not identity-bound")
managed_parent_guard = SMOKE[SMOKE.index("assert_managed_preferences_parent_protected() {"):
                             SMOKE.index("ensure_managed_preferences_directory() {")]
for parent_guard in (
    '["/bin/ls", "-lde", "--", path]',
    'if "+" in fields[0]:',
    "if os.access(path, os.W_OK):",
    "managed preferences parent identity changed during protection probes",
):
    require(parent_guard in managed_parent_guard,
            f"managed-preferences parent guard omits {parent_guard!r}")
managed_cleanup = SMOKE[SMOKE.index("remove_managed_preferences_fixture() {"):
                        SMOKE.index("cleanup() {")]
require("expected_parent_identity" in managed_cleanup and
        "parent_before_unlink" in managed_cleanup and
        managed_cleanup.index("os.unlink(leaf, dir_fd=directory)") <
        managed_cleanup.index("os.close(descriptor)"),
        "managed-preferences cleanup is not parent-bound through unlink")

for upstream_stage_boundary in (
    "stage_upstream_runtime_assets",
    'upstream.crt 0444',
    'upstream.key 0400',
    '/usr/bin/install -o root -g wheel -m 0644 /dev/null',
    '--require-root-owned-hit-log',
    '--expected-hit-log-dev "$root_upstream_hits_dev"',
    '"qualification_contract": "macos_root_upstream_stage_v1"',
    'root_upstream = json.load(open(sys.argv[28]',
    '"root_staged_upstream_assets_qualified": True',
):
    require(upstream_stage_boundary in SMOKE,
            f"native upstream stage omits {upstream_stage_boundary!r}")
for held_log_boundary in (
    "os.O_NOFOLLOW",
    "server.hit_log_fd",
    "fcntl.flock(descriptor, fcntl.LOCK_EX)",
    "require_root_owned_hit_log",
    "expected_hit_log_dev",
    "expected_hit_log_ino",
):
    require(held_log_boundary in UPSTREAM,
            f"upstream helper omits held-log boundary {held_log_boundary!r}")
require('open(self.server.hit_log' not in UPSTREAM and
        'with open(self.server.hit_log' not in UPSTREAM,
        "privileged upstream helper still reopens its hit log by path")
require("macos_root_managed_preferences_native_v1" not in SMOKE and
        "macos_root_managed_preferences_native_v2" not in SMOKE and
        SMOKE.count("macos_root_managed_preferences_native_v3") == 2 and
        "partial_tuple_rejected_by_unit_contract" not in SMOKE and
        '\n    "credentials_absent": True,' not in SMOKE,
        "native managed-preferences emitter/binder contract is stale")
managed_reset = SMOKE.index("reset_managed_preferences_client_phase valid")
managed_evidence = SMOKE.index(
    'python3 - "$evidence_dir/managed-preferences-native.json"', managed_reset
)
managed_privacy = SMOKE.index("assert_managed_patterns_absent_from_evidence", managed_evidence)
require(managed_reset < managed_evidence < managed_privacy,
        "managed-preferences evidence is published before live/reset/privacy postconditions")
require(SMOKE.count("\nassert_managed_patterns_absent_from_evidence\n") == 2 and
        SMOKE.rindex("\nassert_managed_patterns_absent_from_evidence\n") >
        SMOKE.index('with open(sys.argv[1], "x", encoding="utf-8") as stream:'),
        "final retained evidence is not rescanned after result generation")
managed_emitter_match = re.search(
    r'payload = (\{\n(?:    .*\n)+?\})\ndescriptor = os\.open\(sys\.argv\[1\]',
    SMOKE[managed_evidence:],
)
managed_binder_match = re.search(
    r'if managed_preferences != (\{\n(?:    .*\n)+?\}):', SMOKE
)
require(managed_emitter_match is not None and managed_binder_match is not None and
        ast.literal_eval(managed_emitter_match.group(1)) ==
        ast.literal_eval(managed_binder_match.group(1)),
        "managed-preferences v2 emitter and final binder dictionaries differ")
for proof in (
    'LC_ALL=C /usr/bin/profiles status -type enrollment',
    'sudo -n /usr/bin/profiles show -type configuration -all',
    "assert_managed_pattern_file_absent",
    "assert_managed_literal_absent",
    "assert_managed_patterns_absent_from_evidence",
    "rg --no-ignore --hidden -a -lF",
    "case \"$scan_status\" in",
    "assert_managed_preferences_live_isolation",
    "assert_managed_runtime_privacy",
    'ps -p "$pid" -o command=',
    'launchctl print "$launch_target"',
    'managed_update_env_owned=1',
    'launchctl unsetenv WCF_DISABLE_UPDATE_CHECK',
):
    require(proof in SMOKE,
            f"native managed-preferences evidence omits fail-closed proof {proof!r}")
app_id_lines = [
    line for line in SMOKE.splitlines()
    if "managed_native_app_id_value" in line
]
require(app_id_lines == [
    'managed_native_app_id_value="managed-native-smoke-$managed_preferences_fixture_token"',
    '  printf \'%s\\n\' "$managed_native_app_id_value"',
    '  printf \'%s\\n\' "$managed_native_app_id_value"',
    '  printf \'%s\\n\' "$managed_native_app_id_value"',
    '  printf \'%s\\n\' "$managed_native_app_id_value"',
    'unset managed_native_app_id_value',
] and '"$managed_sensitive_patterns" <<\'PY\'' in SMOKE,
        "managed App ID is not confined to protected shell-builtin pattern-file writes")
require(
    'assert_managed_pattern_file_absent "$label removal output"' in SMOKE and
    '"$managed_sensitive_patterns" "$remove_stdout" "$remove_stderr"' in SMOKE and
    '"$evidence_dir/managed-$label-remove-failure.stderr.log"' in SMOKE and
    'assert_managed_pattern_file_absent "$label failed removal output"' in SMOKE and
    SMOKE.count('    "$phase_stdout"\n    "$phase_stderr"\n    "$wcf_dir/wcf-client.log"') == 4 and
    '  "$work_dir/managed-provenance-install.stdout.log"' in SMOKE and
    '  "$work_dir/managed-valid-install.stdout.log"' in SMOKE,
    "managed install/remove output and root-log privacy scans are incomplete")
for exact_field in (
    '"broker_mediated_secret_retrieval_verified": True',
    '"remove_path_managed_retrieval_skipped": True',
    '"locally_readable_mode_domain_rejected_atomically": True',
    '"world_writable_mode_domain_rejected_atomically": True',
    '"malformed_xml_domain_rejected_atomically": True',
    '"unknown_key_domain_rejected_atomically": True',
    '"type_confused_domain_rejected_atomically": True',
    '"update_check_only_profile_applied": True',
    '"guest_mode_preserved": True',
    '"selfserve_mode_preserved": True',
    '"binary_plist_enrollment_tuple_applied": True',
    '"integer_zero_update_opt_out_applied": True',
    '"true_and_one_permit_updates_without_other_opt_out": True',
    '"true_and_one_preserve_other_update_opt_out": True',
    '"matching_partial_targets_completed": True',
    '"foreign_partial_targets_not_mixed": True',
    '"credential_bound_partial_target_preserved": True',
    '"install_and_remove_outputs_scanned": True',
    '"restricted_values_absent_from_process_launchd_logs_and_evidence": True',
    '"status_app_ids_tokens_tenant_ids_and_fixed_path_absent": True',
    '"routing_and_trust_unchanged_while_running_and_after_reset": True',
):
    require(SMOKE.count(exact_field) == 2,
            f"managed-preferences v2 emitter/binder mismatch for {exact_field!r}")

owner_wrapper_start = PREINSTALL.index("run_as_owner() {")
owner_wrapper_end = PREINSTALL.index("\n}", owner_wrapper_start)
owner_wrapper = PREINSTALL[owner_wrapper_start:owner_wrapper_end]
asuser = '/bin/launchctl asuser "$owner_uid"'
sudo_user = '/usr/bin/sudo -n -H -u "$owner_user"'
clean_env = '/usr/bin/env -i HOME="$owner_home" USER="$owner_user" LOGNAME="$owner_user"'
require(asuser in owner_wrapper and sudo_user in owner_wrapper and clean_env in owner_wrapper,
        "preinstall owner maintenance lacks the exact GUI-domain/UID/environment chain")
require(owner_wrapper.index(asuser) < owner_wrapper.index(sudo_user) < owner_wrapper.index(clean_env),
        "preinstall owner maintenance enters the GUI bootstrap namespace in the wrong order")
require('run_as_owner "$prior_binary" --clear-proxy' in PREINSTALL,
        "preinstall proxy cleanup bypasses the owner GUI-domain wrapper")
require('run_as_owner "$prior_binary" --prepare-upgrade' in PREINSTALL,
        "preinstall upgrade snapshot bypasses the owner GUI-domain wrapper")

target_guard = (
    '[ "$#" -ge 3 ] || die "Installer package context is required"',
    '[ "$2" = "/" ] || die "installation location must be the boot-volume root"',
    '[ "$3" = "/" ] || die "target volume must be the boot-volume root"',
)
for script_name, script in (("preinstall", PREINSTALL), ("postinstall", POSTINSTALL)):
    positions = [script.index(fragment) for fragment in target_guard]
    require(positions == sorted(positions), f"{script_name} Installer target guard order is invalid")
    first_package_constant = script.index('label="ai.webcook.wcf-client"')
    require(positions[-1] < first_package_constant,
            f"{script_name} validates its target after resolving package paths")
    result = subprocess.run(
        ["/bin/sh", str(ROOT / f"deployments/macos/{script_name}"),
         "/tmp/fixture.pkg", "/", "/Volumes/ForeignSystem"],
        text=True, capture_output=True, check=False,
    )
    require(result.returncode != 0 and
            "target volume must be the boot-volume root" in result.stderr,
            f"{script_name} does not fail closed for an alternate target volume")

domains = '<domains enable_anywhere="false" enable_currentUserHome="false" enable_localSystem="true"/>'
require(domains in BUILD_PACKAGE,
        "package build does not emit the exact local-system-only domain policy")
require('installer -dominfo -plist -pkg "$output"' in BUILD_PACKAGE and
        '"LocalSystem"' in BUILD_PACKAGE,
        "package build does not verify Installer domain eligibility")
require('productbuild --distribution "$custom_distribution"' in BUILD_PACKAGE,
        "package build does not consume its custom Distribution")
require(
    'print "    <welcome file=\\"welcome.html\\"/>"' in BUILD_PACKAGE
    and 'print "    <conclusion file=\\"conclusion.html\\"/>"' in BUILD_PACKAGE,
    "package build does not declare exact branded Installer pages",
)
require(
    '--resources "$installer_resources"' in BUILD_PACKAGE,
    "package build does not package its offline Installer resources",
)
require(
    '"Distribution", "Resources", "wcf-client-component.pkg"' in INSTALL_WRAPPER
    and '{"welcome.html", "conclusion.html"}' in INSTALL_WRAPPER
    and 'welcome[0].attrib != {"file": "welcome.html"}' in INSTALL_WRAPPER
    and 'conclusion[0].attrib != {"file": "conclusion.html"}' in INSTALL_WRAPPER,
    "install wrapper does not verify the exact branded Installer resource surface",
)
for installer_page_name, installer_page in (
    ("welcome", INSTALLER_WELCOME),
    ("conclusion", INSTALLER_CONCLUSION),
):
    require(
        installer_page.count('<svg class="shield" viewBox="-8 -8 116 116"') == 1
        and 'aria-label="Bypass Gateway"' in installer_page
        and 'fill="#E8391F"' in installer_page
        and 'fill="#161311"' in installer_page,
        f"{installer_page_name} Installer page does not contain the inline Bypass mark",
    )
    require(
        re.search(r'<script|(?:src|href)="https?://', installer_page, re.IGNORECASE) is None,
        f"{installer_page_name} Installer page contains executable or remote content",
    )
require('chmod 0775 "$applications"' in BUILD_PACKAGE and
        'new = "./Applications\\t40775\\t0/80"' in BUILD_PACKAGE and
        'record[30:36] = b"000120"' in BUILD_PACKAGE,
        "package payload does not declare canonical root:admin 0775 Applications metadata")
for script_name, script, variable in (
    ("install wrapper", INSTALL_WRAPPER, "APPLICATIONS_METADATA_BEFORE"),
    ("native smoke", SMOKE, "applications_metadata_before"),
):
    require("0:80:775|0:0:755" in script and variable in script and
            f'"${variable}"' in script,
            f"{script_name} does not preserve both supported safe Applications authorities")

# pkgutil has no supported --verify operation.  Installation qualification and
# lifecycle reconciliation must instead bind supported receipt metadata, path,
# and BOM surfaces to the already-authenticated package payload.
for script_name, script in (
    ("native smoke", SMOKE),
    ("install wrapper", INSTALL_WRAPPER),
    ("preinstall", PREINSTALL),
    ("postinstall", POSTINSTALL),
    ("uninstaller", UNINSTALL),
):
    require("pkgutil --verify" not in script,
            f"{script_name} uses the unsupported pkgutil --verify operation")
for receipt_flag in ("--pkg-info-plist", "--files", "--lsbom"):
    require(f"/usr/sbin/pkgutil {receipt_flag}" in INSTALL_WRAPPER,
            f"install wrapper omits supported receipt surface {receipt_flag}")
    require(f"pkgutil {receipt_flag}" in SMOKE,
            f"native smoke omits supported receipt surface {receipt_flag}")
require("installed receipt path inventory is not exact" in SMOKE and
        "installed receipt path and BOM inventories differ" in SMOKE and
        'metadata.get("pkgid") != "ai.webcook.wcf-client"' in SMOKE,
        "native smoke does not bind exact supported receipt metadata and inventories")
for script_name, script in (("preinstall", PREINSTALL), ("uninstaller", UNINSTALL)):
    require("/usr/sbin/pkgutil --pkg-info" in script and
            "/usr/sbin/pkgutil --files" in script and
            "/usr/sbin/pkgutil --lsbom" in script,
            f"{script_name} does not bind the supported receipt inventory trio")

# Run the real shell assertion against a streaming native-command double. A
# match followed by more output must not become SIGPIPE, and failed inspection
# must fail even in the negated post-uninstall absence check.
keychain_check = "keychain_has_owned_ca() {" + SMOKE.split(
    "keychain_has_owned_ca() {", 1)[1].split("\n}", 1)[0] + "\n}\n"
with tempfile.TemporaryDirectory(prefix="wcf-keychain-assertion-") as temporary:
    fake_security = pathlib.Path(temporary) / "security"
    fake_security.write_text(
        "#!" + sys.executable + "\n"
        "import os, sys, time\n"
        "assert sys.argv[1:] == ['find-certificate', '-a', '-Z', '/fixture/login keychain-db']\n"
        "mode = os.environ['CERTIFICATE_FIXTURE']\n"
        "print('SHA-256 hash: ' + ('ab' if mode != 'absent' else 'cd') * 32, flush=True)\n"
        "time.sleep(0.02)\n"
        "sys.stdout.write('certificate attributes\\n' * 8192)\n"
        "sys.exit(23 if mode == 'error' else 0)\n",
        encoding="utf-8",
    )
    fake_security.chmod(0o700)
    for mode in ("present", "absent", "error"):
        for uninstall in (False, True):
            command = "! keychain_has_owned_ca" if uninstall else "keychain_has_owned_ca"
            script = ("set -Eeuo pipefail\ndie() { exit 97; }\n"
                      "owned_keychain='/fixture/login keychain-db'\n"
                      "ca_fingerprint=" + "AB" * 32 + "\n" + keychain_check + command + "\n")
            environment = dict(os.environ, PATH=temporary + os.pathsep + os.environ["PATH"],
                               CERTIFICATE_FIXTURE=mode)
            result = subprocess.run(["/bin/bash", "-c", script], env=environment,
                                    capture_output=True, timeout=5)
            expected = 97 if mode == "error" else int((mode == "absent") != uninstall)
            require(result.returncode == expected,
                    f"native keychain assertion mishandled {mode}, uninstall={uninstall}")

require('security add-trusted-cert -r trustAsRoot -p ssl -k "$login_keychain" "$root_upstream_cert"' in SMOKE,
        "isolated upstream trust is not constrained to the exact SSL leaf and login keychain")
require(SMOKE.index("upstream_fixture_trust_owned=1\n") <
        SMOKE.index("security add-trusted-cert -r trustAsRoot"),
        "partial upstream trust mutation is not tracked for cleanup")
require('remove_upstream_fixture_trust || die' in SMOKE and
        SMOKE.index('remove_upstream_fixture_trust || die') <
        SMOKE.index('start_routing_watchdog post-isolation-safe'),
        "isolated leaf trust survives restoration of native product routing")
remove_fixture_trust = "remove_upstream_fixture_trust() {" + SMOKE.split(
    "remove_upstream_fixture_trust() {", 1)[1].split("\n}", 1)[0] + "\n}\n"
for failure in ("none", "identity", "remove", "delete", "present", "inspect"):
    script = """set -Eeuo pipefail
upstream_fixture_trust_owned=1
root_upstream_cert=/fixture/upstream.crt
root_upstream_cert_sha256=abc
upstream_fixture_sha256=""" + "AB" * 32 + """
login_keychain='/fixture/login keychain-db'
assert_root_stage_identity() { [[ "$FAILURE" != identity ]]; }
shasum() { printf 'abc  /fixture/upstream.crt\n'; }
security() {
  printf '%s\n' "$1"
  [[ "$FAILURE" != remove || "$1" != remove-trusted-cert ]] || return 23
  [[ "$FAILURE" != delete || "$1" != delete-certificate ]] || return 23
}
keychain_has_owned_ca() {
  case "$FAILURE" in present) return 0;; inspect) exit 97;; *) return 1;; esac
}
""" + remove_fixture_trust + """
if remove_upstream_fixture_trust; then
  [[ "$upstream_fixture_trust_owned" == 0 && "$FAILURE" == none ]]
else
  [[ "$upstream_fixture_trust_owned" == 1 && "$FAILURE" != none ]]
fi
"""
    result = subprocess.run(["/bin/bash", "-c", script], env=dict(os.environ, FAILURE=failure),
                            capture_output=True, timeout=5)
    require(result.returncode == 0, f"upstream leaf cleanup lost ownership after {failure}")
    if failure == "identity":
        require(not result.stdout, "changed upstream fixture identity reached a trust mutation")

# launchctl can stream a large job description after its PID. The exact shell
# probes must drain that output under pipefail while retaining only the first PID.
with tempfile.TemporaryDirectory(prefix="wcf-launchctl-stream-") as temporary:
    emitter = pathlib.Path(temporary) / "emit.py"
    emitter.write_text("import sys, time\nprint('    pid = 123', flush=True)\n"
                       "time.sleep(0.02)\nsys.stdout.write('job attribute\\n' * 8192)\n"
                       "print('    pid = 456')\n", encoding="utf-8")
    for function in ("broker_pid", "launchagent_pid"):
        prefix = function + "() {"
        body = prefix + SMOKE.split(prefix, 1)[1].split("\n}", 1)[0] + "\n}\n"
        script = ('set -Eeuo pipefail\nlaunch_target=fixture\nbroker_target=fixture\n'
                  'launchctl() { "$PYTHON" "$EMITTER"; }\n' + body + function + "\n")
        result = subprocess.run(["/bin/bash", "-c", script],
                                env=dict(os.environ, PYTHON=sys.executable, EMITTER=str(emitter)),
                                capture_output=True, timeout=5)
        require(result.returncode == 0 and result.stdout == b"123\n",
                f"{function} failed to drain streamed launchctl output")
require("{print $3; exit}" not in SMOKE,
        "a native PID observation still closes launchctl's pipe early")

print("test-smoke-safety-contract: PASS")
