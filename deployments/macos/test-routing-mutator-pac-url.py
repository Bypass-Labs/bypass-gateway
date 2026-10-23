#!/usr/bin/env python3
"""Compile only the mutator's pure PAC validator; never invoke native mutation."""

import pathlib
import subprocess
import sys
import tempfile
import unittest


@unittest.skipUnless(sys.platform == "darwin", "Foundation validator requires macOS")
class MutatorPACURLTests(unittest.TestCase):
    def test_exact_canonical_versioned_and_legacy_urls(self):
        source = pathlib.Path(__file__).with_name("wcf-routing-mutator.m").read_text()
        function = "static BOOL WCFCanonicalPACURL" + source.split("static BOOL WCFCanonicalPACURL", 1)[1].split("\nstatic ", 1)[0]
        main = r'''
int main(int argc, const char *argv[]) {
    @autoreleasepool {
        for (int i = 1; i < argc; ++i) {
            printf("%d\n", WCFCanonicalPACURL([NSString stringWithUTF8String:argv[i]]) ? 1 : 0);
        }
    }
    return 0;
}
'''
        base = "http://127.0.0.1:8401/proxy.pac"
        version = base + "?v=" + "a" * 64
        good = [base, version, "http://[::1]:65535/proxy.pac?v=" + "0" * 64,
                "http://localhost:1/proxy.pac?v=" + "f" * 64]
        bad = [base + "?", base + "?v=", base + "?v=" + "A" * 64,
               base + "?v=" + "a" * 63, version + "&other=1", version + "#",
               version + "\n", " " + version, version.replace(":8401/", ":08401/"),
               version.replace(":8401/", ":65536/"), version.replace("127.0.0.1", "127.0.0.2"),
               base + "?v=" + "%61" * 64]
        with tempfile.TemporaryDirectory(prefix="wcf-pac-validator-") as temporary:
            root = pathlib.Path(temporary)
            source_path, binary = root / "validator.m", root / "validator"
            source_path.write_text("#import <Foundation/Foundation.h>\n" + function + main)
            subprocess.run(["/usr/bin/xcrun", "clang", "-fobjc-arc", "-framework", "Foundation",
                            str(source_path), "-o", str(binary)], check=True, timeout=30,
                           capture_output=True)
            result = subprocess.run([str(binary), *good, *bad], check=True, text=True,
                                    capture_output=True, timeout=5)
        self.assertEqual(result.stdout.splitlines(), ["1"] * len(good) + ["0"] * len(bad))


if __name__ == "__main__":
    unittest.main()
