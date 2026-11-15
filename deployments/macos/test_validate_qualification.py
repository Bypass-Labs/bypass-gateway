#!/usr/bin/env python3

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path


SCRIPT = Path(__file__).with_name("validate-qualification.py")
SPEC = importlib.util.spec_from_file_location("validate_macos_qualification", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
VALIDATOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VALIDATOR)


COMMIT = "0123456789abcdef0123456789abcdef01234567"
VERSION = "4.5.6"


class QualificationValidatorTests(unittest.TestCase):
    def fixture(self, *, level: str = "native"):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        package = root / "wcf-client-macos-universal.pkg"
        package.write_bytes(b"exact signed package bytes")
        digest = hashlib.sha256(package.read_bytes()).hexdigest()
        extension = root / "wcf-sensor-chrome.zip"
        extension_entries = {
            "manifest.json": json.dumps(
                {
                    "manifest_version": 3,
                    "name": "Bypass Gateway Sensor",
                    "version": "0.2.0",
                },
                sort_keys=True,
            ).encode(),
            "dist/background.js": b"console.log('qualification fixture')\n",
            "icons/icon-16.png": b"fixture-icon",
        }
        with zipfile.ZipFile(extension, "w") as archive:
            for name, payload in extension_entries.items():
                archive.writestr(name, payload)
        extension_digest = hashlib.sha256(extension.read_bytes()).hexdigest()
        evidence = root / "evidence"
        evidence.mkdir()
        extension_evidence = evidence / "chrome-extension"
        extension_evidence.mkdir()
        flags = {
            "native_mock_qualified": True,
            "production_enrollment": False,
            "safari_verified": False,
            "prior_version_upgrade_verified": False,
            "full_parity_qualified": False,
        }
        result = {
            "ok": True,
            "expected_version": VERSION,
            "expected_build": COMMIT,
            "source_commit": COMMIT,
            "package_sha256": digest,
            "package_trust": "developer_id_notarized" if level == "candidate" else "local_adhoc",
            "qualification_contract": "macos_desktop_package_native_mock_v2",
            "custom_rule_classes": 7,
            "extension_zip_sha256": extension_digest,
            "extension_version": "0.2.0",
            "chrome_extension_full_rule_parity": True,
            "chrome_extension_install_mode": "macos-ui",
            "chrome_extension_profiles": 2,
            "chrome_extension_policy_cases": 242,
            "chrome_extension_usage_events": 170,
            "chrome_extension_sensor_events": 384,
            "chrome_extension_restart_verified": True,
            "operator_openai_access_protected": True,
            "operator_proxy_environment_protected": True,
            "operator_proxy_environment_probe_count": 2,
            "watchdog_verified": True,
            "watchdog_lifecycles_verified": 2,
            "max_unsafe_interval": 0,
            **flags,
        }
        (evidence / "result.json").write_text(json.dumps(result), encoding="utf-8")
        (evidence / "package.sha256").write_text(
            f"{digest}  {package}\n", encoding="utf-8"
        )
        (extension_evidence / "extension-package.json").write_text(
            json.dumps(
                {
                    "ok": True,
                    "archive_sha256": extension_digest,
                    "entries": len(extension_entries),
                    "expanded_bytes": sum(map(len, extension_entries.values())),
                    "name": "Bypass Gateway Sensor",
                    "version": "0.2.0",
                }
            ),
            encoding="utf-8",
        )
        phases = ["monitor", "denylist", "allowlist", "rule-controls"]
        (extension_evidence / "macos-extension-summary.json").write_text(
            json.dumps(
                {
                    "ok": True,
                    "qualification_contract": "extension_full_rule_parity_v2",
                    "extension_install_mode": "macos-ui",
                    "profile_count": 2,
                    "case_count": 242,
                    "application_policy_phases": phases,
                    "telemetry_verified": True,
                    "evidence_proof_verified": True,
                    "refresh_verified": True,
                    "cleanup_verified": True,
                    "extension_usage_events": 170,
                    "sensor_events": 384,
                    "profiles": [
                        {
                            "profile": number,
                            "device_id": f"ext-profile-{number}",
                            "cases": 121,
                            "application_policy_phases": phases,
                            "restart_ok": True,
                        }
                        for number in (1, 2)
                    ],
                }
            ),
            encoding="utf-8",
        )
        (extension_evidence / "retained-evidence-sanitization.json").write_text(
            json.dumps(
                {
                    "ok": True,
                    "app_id_absent": True,
                    "gateway_url_replaced_by_match_witness": True,
                    "json_files_sanitized": 9,
                    "identity_fields_replaced": 27,
                }
            ),
            encoding="utf-8",
        )
        args = argparse.Namespace(
            evidence_dir=str(evidence),
            package=str(package),
            extension_zip=str(extension),
            expected_version=VERSION,
            expected_extension_version="0.2.0",
            expected_build=COMMIT,
            source_commit=COMMIT,
            level=level,
            write_attestation=None,
        )
        return package, evidence, result, args

    def rewrite_result(self, evidence: Path, result: dict[str, object]) -> None:
        (evidence / "result.json").write_text(json.dumps(result), encoding="utf-8")

    def test_native_evidence_is_exactly_bound(self):
        package, _, _, args = self.fixture()
        attestation = VALIDATOR.validate(args)
        self.assertEqual(attestation["qualification_level"], "native")
        self.assertEqual(attestation["attestation_type"], "native")
        self.assertEqual(
            attestation["qualification_contract"],
            "macos_desktop_package_native_attestation_v2",
        )
        self.assertEqual(attestation["schema_version"], 2)
        self.assertTrue(attestation["qualified"])
        self.assertEqual(
            attestation["package_sha256"], hashlib.sha256(package.read_bytes()).hexdigest()
        )
        self.assertFalse(attestation["full_parity_qualified"])
        self.assertTrue(attestation["chrome_extension_full_rule_parity"])
        self.assertEqual(attestation["chrome_extension_policy_cases"], 242)

    def test_root_staged_package_checksum_keeps_release_artifact_name(self):
        package, evidence, _, args = self.fixture()
        stage = package.parent / "root stage"
        stage.mkdir()
        staged = stage / "candidate.pkg"
        staged.write_bytes(package.read_bytes())
        smoke = (SCRIPT.parents[2] / "scripts/qa/macos-client-smoke.sh").read_text()
        capture = next(line for line in smoke.splitlines() if line.startswith('package_filename='))
        start = smoke.index('package_digest="$(shasum -a 256 "$package"')
        recording = smoke[start:smoke.index('\n\nprintf', start)]
        completed = subprocess.run(
            ["bash", "-eu", "-o", "pipefail", "-c",
             'package="$1"; evidence_dir="$3"\n' + capture +
             '\npackage="$2"\n' + recording,
             "_", str(package), str(staged), str(evidence)],
            text=True, capture_output=True, timeout=10,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        attestation = VALIDATOR.validate(args)
        self.assertEqual(attestation["package_sha256"], hashlib.sha256(staged.read_bytes()).hexdigest())
        self.assertEqual(attestation["package_filename"], package.name)

    def test_notarized_candidate_requires_native_pass_and_explicit_external_gaps(self):
        _, evidence, result, args = self.fixture()
        args.level = "candidate"
        result["package_trust"] = "developer_id_notarized"
        self.rewrite_result(evidence, result)
        attestation = VALIDATOR.validate(args)
        self.assertEqual(attestation["qualification_level"], "candidate")
        self.assertEqual(attestation["package_trust"], "developer_id_notarized")
        self.assertFalse(attestation["production_enrollment"])

        result["prior_version_upgrade_verified"] = True
        self.rewrite_result(evidence, result)
        with self.assertRaisesRegex(
            VALIDATOR.QualificationError, "prior_version_upgrade_verified"
        ):
            VALIDATOR.validate(args)

    def test_release_assurance_cannot_be_self_asserted(self):
        _, _, _, args = self.fixture(level="candidate")
        args.level = "release"
        with self.assertRaisesRegex(VALIDATOR.QualificationError, "aggregate-qualification"):
            VALIDATOR.validate(args)

    def test_native_evidence_cannot_claim_full_release_assurance(self):
        _, evidence, result, args = self.fixture()
        result["full_parity_qualified"] = True
        self.rewrite_result(evidence, result)
        with self.assertRaisesRegex(VALIDATOR.QualificationError, "full_parity_qualified"):
            VALIDATOR.validate(args)

    def test_package_digest_mismatch_is_rejected(self):
        package, _, _, args = self.fixture()
        package.write_bytes(b"different package")
        with self.assertRaisesRegex(VALIDATOR.QualificationError, "package_sha256"):
            VALIDATOR.validate(args)

    def test_extension_digest_mismatch_is_rejected(self):
        _, _, _, args = self.fixture()
        extension = Path(args.extension_zip)
        extension.write_bytes(extension.read_bytes() + b"tampered trailing bytes")
        with self.assertRaisesRegex(VALIDATOR.QualificationError, "extension_zip_sha256"):
            VALIDATOR.validate(args)

    def test_extension_summary_count_mismatch_is_rejected(self):
        _, evidence, _, args = self.fixture()
        summary_path = evidence / "chrome-extension" / "macos-extension-summary.json"
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        summary["case_count"] = 241
        summary_path.write_text(json.dumps(summary), encoding="utf-8")
        with self.assertRaisesRegex(VALIDATOR.QualificationError, "case_count"):
            VALIDATOR.validate(args)

    def test_extension_sanitization_witness_is_required(self):
        _, evidence, _, args = self.fixture()
        record_path = (
            evidence / "chrome-extension" / "retained-evidence-sanitization.json"
        )
        record = json.loads(record_path.read_text(encoding="utf-8"))
        record["app_id_absent"] = False
        record_path.write_text(json.dumps(record), encoding="utf-8")
        with self.assertRaisesRegex(VALIDATOR.QualificationError, "app_id_absent"):
            VALIDATOR.validate(args)

    def test_recorded_checksum_mismatch_is_rejected(self):
        _, evidence, _, args = self.fixture()
        (evidence / "package.sha256").write_text(
            f"{'f' * 64}  wcf-client-macos-universal.pkg\n", encoding="utf-8"
        )
        with self.assertRaisesRegex(VALIDATOR.QualificationError, "recorded package checksum"):
            VALIDATOR.validate(args)

    def test_source_identity_mismatch_is_rejected(self):
        _, _, _, args = self.fixture()
        args.source_commit = "f" * 40
        with self.assertRaisesRegex(VALIDATOR.QualificationError, "same commit"):
            VALIDATOR.validate(args)

    def test_missing_explicit_boolean_is_rejected(self):
        _, evidence, result, args = self.fixture(level="candidate")
        del result["safari_verified"]
        self.rewrite_result(evidence, result)
        with self.assertRaisesRegex(VALIDATOR.QualificationError, "safari_verified"):
            VALIDATOR.validate(args)

    def test_duplicate_identity_field_is_rejected(self):
        _, evidence, _, args = self.fixture()
        (evidence / "result.json").write_text(
            '{"ok":true,"ok":false}', encoding="utf-8"
        )
        with self.assertRaisesRegex(VALIDATOR.QualificationError, "duplicate field"):
            VALIDATOR.validate(args)


if __name__ == "__main__":
    unittest.main()
