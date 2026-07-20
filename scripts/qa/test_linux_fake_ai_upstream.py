#!/usr/bin/env python3
"""Focused regression tests for deterministic Linux browser fixture traffic."""

from __future__ import annotations

import importlib.util
import pathlib
import tempfile
import threading
import unittest
import urllib.request
from typing import Any


def load_fixture() -> Any:
    path = pathlib.Path(__file__).with_name("linux-fake-ai-upstream.py")
    spec = importlib.util.spec_from_file_location("wcf_linux_fake_ai_upstream", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load Linux AI fixture")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


FIXTURE = load_fixture()


class FixturePageTests(unittest.TestCase):
    def test_composer_page_suppresses_implicit_favicon_navigation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            server = FIXTURE.http.server.ThreadingHTTPServer(
                ("127.0.0.1", 0), FIXTURE.SmokeHandler
            )
            server.hit_log = str(pathlib.Path(directory) / "hits.jsonl")
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                url = (
                    f"http://127.0.0.1:{server.server_address[1]}"
                    "/extension-e2e/linux-product"
                )
                with urllib.request.urlopen(url, timeout=5) as response:
                    payload = response.read().decode("utf-8")
                self.assertEqual(response.status, 200)
                self.assertEqual(payload.count('rel="icon" href="data:,"'), 1)
                self.assertNotIn("/favicon.ico", payload)
                self.assertIn('id="wcf-extension-e2e-prompt"', payload)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
