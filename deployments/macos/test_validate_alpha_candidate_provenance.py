#!/usr/bin/env python3

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).with_name("validate-alpha-candidate-provenance.py")
SPEC = importlib.util.spec_from_file_location(
    "validate_alpha_candidate_provenance", SCRIPT
)
assert SPEC is not None and SPEC.loader is not None
VALIDATOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VALIDATOR)

RUN_ID = 123456789
COMMIT = "0123456789abcdef0123456789abcdef01234567"
VERSION = "4.5.6"


class AlphaCandidateProvenanceTests(unittest.TestCase):
    def fixture(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        package = root / "wcf-client-macos-universal.pkg"
        package.write_bytes(b"exact ad-hoc alpha package")
        provenance = root / "macos-candidate-provenance.json"
        result = {
            "schema_version": 1,
            "candidate_run_id": RUN_ID,
            "candidate_run_attempt": 2,
            "source_commit": COMMIT,
            "version": VERSION,
            "build": COMMIT,
            "package_filename": package.name,
            "package_sha256": hashlib.sha256(package.read_bytes()).hexdigest(),
            "package_trust": "local_adhoc",
            "distribution": "alpha",
            "notarized": False,
            "gatekeeper": "manual_override_required",
        }
        provenance.write_text(json.dumps(result), encoding="utf-8")
        args = argparse.Namespace(
            provenance=str(provenance),
            package=str(package),
            expected_run_id=RUN_ID,
            expected_run_attempt=2,
            expected_source=COMMIT,
            expected_version=VERSION,
            write_validated=None,
        )
        return package, provenance, result, args

    @staticmethod
    def rewrite(path: Path, result: dict[str, object]) -> None:
        path.write_text(json.dumps(result), encoding="utf-8")

    def test_exact_alpha_candidate_provenance_passes(self):
        package, _, _, args = self.fixture()
        validated = VALIDATOR.validate(args)
        self.assertEqual(
            validated["package_sha256"],
            hashlib.sha256(package.read_bytes()).hexdigest(),
        )
        self.assertEqual(validated["package_trust"], "local_adhoc")
        self.assertIs(validated["notarized"], False)

    def test_package_digest_mismatch_fails(self):
        package, _, _, args = self.fixture()
        package.write_bytes(b"changed package")
        with self.assertRaisesRegex(VALIDATOR.ProvenanceError, "package_sha256"):
            VALIDATOR.validate(args)

    def test_candidate_identity_mismatch_fails(self):
        _, _, _, args = self.fixture()
        args.expected_run_id += 1
        with self.assertRaisesRegex(VALIDATOR.ProvenanceError, "candidate_run_id"):
            VALIDATOR.validate(args)
        args.expected_run_id -= 1
        args.expected_source = "f" * 40
        with self.assertRaisesRegex(VALIDATOR.ProvenanceError, "source_commit"):
            VALIDATOR.validate(args)

    def test_cannot_claim_notarization_or_stable_distribution(self):
        _, provenance, result, args = self.fixture()
        result["notarized"] = True
        self.rewrite(provenance, result)
        with self.assertRaisesRegex(VALIDATOR.ProvenanceError, "notarized"):
            VALIDATOR.validate(args)
        result["notarized"] = False
        result["distribution"] = "stable"
        self.rewrite(provenance, result)
        with self.assertRaisesRegex(VALIDATOR.ProvenanceError, "distribution"):
            VALIDATOR.validate(args)

    def test_duplicate_or_extra_fields_fail(self):
        _, provenance, result, args = self.fixture()
        provenance.write_text(
            '{"schema_version":1,"schema_version":1}', encoding="utf-8"
        )
        with self.assertRaisesRegex(VALIDATOR.ProvenanceError, "duplicates"):
            VALIDATOR.validate(args)
        result["untrusted_claim"] = True
        self.rewrite(provenance, result)
        with self.assertRaisesRegex(VALIDATOR.ProvenanceError, "unexpected"):
            VALIDATOR.validate(args)


if __name__ == "__main__":
    unittest.main()
