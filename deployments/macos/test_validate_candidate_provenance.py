#!/usr/bin/env python3

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).with_name("validate-candidate-provenance.py")
SPEC = importlib.util.spec_from_file_location("validate_candidate_provenance", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
VALIDATOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VALIDATOR)

RUN_ID = 123456789
COMMIT = "0123456789abcdef0123456789abcdef01234567"
VERSION = "4.5.6"
TEAM = "A1B2C3D4E5"
NOTARY_ID = "12345678-1234-4234-8234-123456789abc"


class CandidateProvenanceTests(unittest.TestCase):
    def fixture(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        package = root / "wcf-client-macos-universal.pkg"
        package.write_bytes(b"exact stapled package")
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
            "package_trust": "developer_id_notarized",
            "apple_team_id": TEAM,
            "application_identity": f"Developer ID Application: WebCook Test ({TEAM})",
            "installer_identity": f"Developer ID Installer: WebCook Test ({TEAM})",
            "notarization_id": NOTARY_ID,
            "notarization_status": "Accepted",
        }
        provenance.write_text(json.dumps(result), encoding="utf-8")
        args = argparse.Namespace(
            provenance=str(provenance),
            package=str(package),
            expected_run_id=RUN_ID,
            expected_run_attempt=2,
            expected_source=COMMIT,
            expected_version=VERSION,
            expected_team_id=TEAM,
            expected_application_identity=f"Developer ID Application: WebCook Test ({TEAM})",
            expected_installer_identity=f"Developer ID Installer: WebCook Test ({TEAM})",
            write_validated=None,
        )
        return package, provenance, result, args

    def rewrite(self, path: Path, result: dict[str, object]) -> None:
        path.write_text(json.dumps(result), encoding="utf-8")

    def test_exact_candidate_provenance_passes(self):
        package, _, _, args = self.fixture()
        validated = VALIDATOR.validate(args)
        self.assertEqual(validated["package_sha256"], hashlib.sha256(package.read_bytes()).hexdigest())
        self.assertEqual(validated["notarization_id"], NOTARY_ID)

    def test_package_digest_mismatch_fails(self):
        package, _, _, args = self.fixture()
        package.write_bytes(b"changed package")
        with self.assertRaisesRegex(VALIDATOR.ProvenanceError, "package_sha256"):
            VALIDATOR.validate(args)

    def test_candidate_run_mismatch_fails(self):
        _, _, _, args = self.fixture()
        args.expected_run_id += 1
        with self.assertRaisesRegex(VALIDATOR.ProvenanceError, "candidate_run_id"):
            VALIDATOR.validate(args)

    def test_source_or_version_mismatch_fails(self):
        _, _, _, args = self.fixture()
        args.expected_source = "f" * 40
        with self.assertRaisesRegex(VALIDATOR.ProvenanceError, "source_commit"):
            VALIDATOR.validate(args)

    def test_team_and_identity_must_all_match(self):
        _, provenance, result, args = self.fixture()
        result["installer_identity"] = "Developer ID Installer: Foreign (ZZZZZZZZZZ)"
        self.rewrite(provenance, result)
        with self.assertRaisesRegex(VALIDATOR.ProvenanceError, "installer_identity"):
            VALIDATOR.validate(args)

    def test_notary_status_and_uuid_are_exact(self):
        _, provenance, result, args = self.fixture()
        result["notarization_status"] = "In Progress"
        self.rewrite(provenance, result)
        with self.assertRaisesRegex(VALIDATOR.ProvenanceError, "notarization_status"):
            VALIDATOR.validate(args)
        result["notarization_status"] = "Accepted"
        result["notarization_id"] = "not-a-uuid"
        self.rewrite(provenance, result)
        with self.assertRaisesRegex(VALIDATOR.ProvenanceError, "UUID"):
            VALIDATOR.validate(args)

    def test_duplicate_or_extra_fields_fail(self):
        _, provenance, result, args = self.fixture()
        provenance.write_text('{"schema_version":1,"schema_version":1}', encoding="utf-8")
        with self.assertRaisesRegex(VALIDATOR.ProvenanceError, "duplicates"):
            VALIDATOR.validate(args)
        result["untrusted_claim"] = True
        self.rewrite(provenance, result)
        with self.assertRaisesRegex(VALIDATOR.ProvenanceError, "unexpected"):
            VALIDATOR.validate(args)


if __name__ == "__main__":
    unittest.main()
