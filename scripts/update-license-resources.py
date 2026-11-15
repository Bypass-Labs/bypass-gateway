#!/usr/bin/env python3
"""Render the canonical source notices for Windows and macOS installer UI."""

from html import escape
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
documents = [(name, (ROOT / name).read_text(encoding="utf-8")) for name in
             ("LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md")]
text = "Bypass Gateway — open-source licenses and notices\n\n" + "\n\n".join(
    name + "\n\n" + content for name, content in documents
)


def rtf_escape(value):
    encoded = []
    for char in value:
        if char in "\\{}":
            encoded.append("\\" + char)
        elif char == "\n":
            encoded.append("\\par\n")
        elif ord(char) < 128:
            encoded.append(char)
        else:
            # RTF Unicode escapes are signed UTF-16 code units.
            raw = char.encode("utf-16-le")
            for i in range(0, len(raw), 2):
                unit = int.from_bytes(raw[i:i + 2], "little")
                encoded.append("\\u" + str(unit if unit < 32768 else unit - 65536) + "?")
    return "".join(encoded)


(ROOT / "deployments/msi/license.rtf").write_text(
    "{\\rtf1\\ansi\\deff0{\\fonttbl{\\f0\\fswiss Segoe UI;}}\n"
    "\\viewkind4\\uc1\\pard\\f0\\fs18\n" + rtf_escape(text) + "\n}\n",
    encoding="ascii",
)
(ROOT / "deployments/macos/installer-ui/license.html").write_text(
    "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
    "<title>Bypass Gateway licenses</title>"
    "<style>body{font:12px -apple-system,sans-serif;margin:24px}"
    "pre{white-space:pre-wrap;overflow-wrap:anywhere}</style></head>"
    "<body><h1>Open-source licenses and notices</h1><pre>" + escape(text) +
    "</pre></body></html>\n", encoding="utf-8",
)
print("Updated Windows RTF and macOS HTML from the canonical notices.")
