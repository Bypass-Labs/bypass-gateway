#!/usr/bin/env python3

from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import importlib.util
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from deployments.macos import test_aggregate_qualification as qualification_fixture


REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts/qa/macos-production-desktop-evidence.py"
SPEC = importlib.util.spec_from_file_location("macos_production_desktop_evidence", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
IMPORTER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(IMPORTER)
AGGREGATOR = qualification_fixture.AGGREGATOR


# Small RFC 8032 reference signer used only to create deterministic test evidence.
_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _recover_x(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q:
        x = x * _I % _Q
    return _Q - x if x & 1 else x


_BASE_Y = 4 * pow(5, _Q - 2, _Q) % _Q
_BASE = (_recover_x(_BASE_Y), _BASE_Y)


def _point_add(left: tuple[int, int], right: tuple[int, int]) -> tuple[int, int]:
    x1, y1 = left
    x2, y2 = right
    product = _D * x1 * x2 * y1 * y2 % _Q
    return (
        (x1 * y2 + x2 * y1) * pow(1 + product, _Q - 2, _Q) % _Q,
        (y1 * y2 + x1 * x2) * pow(1 - product, _Q - 2, _Q) % _Q,
    )


def _scalar_mult(point: tuple[int, int], scalar: int) -> tuple[int, int]:
    result = (0, 1)
    addend = point
    while scalar:
        if scalar & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        scalar >>= 1
    return result


def _encode_point(point: tuple[int, int]) -> bytes:
    x, y = point
    encoded = y | ((x & 1) << 255)
    return encoded.to_bytes(32, "little")


def ed25519_key(seed: bytes) -> tuple[bytes, callable]:
    hashed = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(hashed[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    public = _encode_point(_scalar_mult(_BASE, scalar))

    def sign(message: bytes) -> bytes:
        nonce = int.from_bytes(hashlib.sha512(hashed[32:] + message).digest(), "little") % _L
        encoded_nonce = _encode_point(_scalar_mult(_BASE, nonce))
        challenge = int.from_bytes(
            hashlib.sha512(encoded_nonce + public + message).digest(), "little"
        ) % _L
        scalar_part = (nonce + challenge * scalar) % _L
        return encoded_nonce + scalar_part.to_bytes(32, "little")

    return public, sign


def proof_payload(tenant: str, device: str, policy: str, bundle: str) -> bytes:
    result = bytearray(b"WCF_EVIDENCE_PROOF_V1")
    for value in (tenant, device, "pb", policy, bundle):
        encoded = value.encode("utf-8")
        result.extend(len(encoded).to_bytes(4, "big"))
        result.extend(encoded)
    return bytes(result)


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL is required by the qualification fixture")
class DesktopEvidenceImporterTests(unittest.TestCase):
    maxDiff = 4000

    def setUp(self) -> None:
        producer = qualification_fixture.QualificationAggregatorTests(
            "test_exact_candidate_and_artifact_verified_evidence_pass"
        )
        self.addCleanup(producer.doCleanups)
        _, _, _, _, values, _ = producer.fixture()
        self.payload = copy.deepcopy(values["production_payload"])
        self.tenant_id = "prod-tenant-private-id"
        self.device_id = "prod-device-private-id"
        tenant_hash = IMPORTER.sha256_text(self.tenant_id)
        device_hash = IMPORTER.sha256_text(self.device_id)
        self.payload["tenant_id_sha256"] = tenant_hash
        self.payload["device_id_sha256"] = device_hash
        self.payload["desktop_activity_corpus_sha256"] = "0" * 64
        for collection in (
            "browsers",
            "rule_cases",
            "application_policy_cases",
            "routing_cases",
        ):
            for case in self.payload[collection]:
                case["device_id_sha256"] = device_hash
        for action in self.payload["custom_rule_lifecycle"]:
            action["tenant_id_sha256"] = tenant_hash

        self.public_key, self.sign = ed25519_key(
            hashlib.sha256(b"macos production evidence test key").digest()
        )
        self.jwks = {
            "keys": [
                {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "alg": "EdDSA",
                    "use": "sig",
                    "kid": "prod-ed25519-key",
                    "x": base64.urlsafe_b64encode(self.public_key)
                    .rstrip(b"=")
                    .decode("ascii"),
                }
            ]
        }
        self.bundle_wires, self.bundles = self.make_bundle_wires()
        self.custom_by_taxonomy = {
            case["behavior_taxonomy"]: case
            for case in self.payload["rule_cases"]
            if case["rule_kind"] == "custom"
        }
        self.projections = AGGREGATOR.expected_desktop_activity_corpus(
            self.payload, self.custom_by_taxonomy
        )
        proof_by_pair = {
            (bundle["policy_version"], bundle["bundle_version"]): bundle[
                "evidence_proof"
            ]
            for bundle in self.bundles
        }
        local_events = [self.raw_event(projection) for projection in self.projections]
        admin_events = []
        for event in local_events:
            admin = copy.deepcopy(event)
            admin.update(
                {
                    "device_id": self.device_id,
                    "source": "macos",
                    "evidence_proof": proof_by_pair[
                        (event["policy_version"], event["bundle_version"])
                    ],
                }
            )
            admin_events.append(admin)
        pages = []
        for offset in range(0, len(admin_events), 50):
            pages.append(
                {
                    "offset": offset,
                    "limit": 50,
                    "total": len(admin_events),
                    "events": admin_events[offset : offset + 50],
                }
            )
        self.values = {
            "draft-cases.json": self.payload,
            "local-activity.json": {
                "schema_version": 1,
                "capture_type": "macos_production_local_activity_v1",
                "tenant_id": self.tenant_id,
                "device_id": self.device_id,
                "source": "macos",
                "events": local_events,
            },
            "admin-activity-pages.json": {
                "schema_version": 1,
                "capture_type": "macos_production_admin_activity_v1",
                "tenant_id": self.tenant_id,
                "device_id": self.device_id,
                "source": "macos",
                "pages": pages,
            },
            "signed-bundles.json": {
                "schema_version": 1,
                "capture_type": "macos_production_signed_bundles_v1",
                "tenant_id": self.tenant_id,
                "device_id": self.device_id,
                "jwks": self.jwks,
                "bundle_wires": self.bundle_wires,
                "route_oracle": [
                    {"host": host, "route": "DIRECT"}
                    for host in IMPORTER.DIRECT_PROBES
                ]
                + [
                    {"host": host, "route": "PROXY"}
                    for host in IMPORTER.BOUNDARY_PROBES
                ],
            },
        }
        upstream_oracle = IMPORTER.expected_upstream_oracle(self.payload)
        self.values["upstream-hits.json"] = {
            "schema_version": 1,
            "capture_type": "macos_production_upstream_hits_v1",
            "tenant_id": self.tenant_id,
            "device_id": self.device_id,
            "query_id": "00000000-0000-0000-0000-00000000ffff",
            "window_start": "2026-07-21T18:00:00Z",
            "window_end": "2026-07-21T18:10:00Z",
            "candidate_request_ids": [item["request_id"] for item in upstream_oracle],
            "hits": [
                {
                    "request_id": item["request_id"],
                    "timestamp": "2026-07-21T18:05:00Z",
                    "destination_sha256": item["destination_sha256"],
                }
                for item in upstream_oracle
                if item["expected_hits"] == 1
            ],
            "query_complete": True,
        }
        self.tooling = {
            "importer_sha256": self.file_digest(SCRIPT),
            "verifier_sha256": self.file_digest(
                REPO_ROOT / "cmd/evidence-proof-verifier/main.go"
            ),
            "verifier_dependencies_sha256": (
                IMPORTER.verifier_dependency_digest_from_files()
            ),
            "go_mod_sha256": self.file_digest(REPO_ROOT / "go.mod"),
            "go_executable_sha256": IMPORTER.sha256_text("test-go-executable"),
            "go_version": "go1.26.11",
        }

    @staticmethod
    def file_digest(path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def make_bundle_wires(self) -> tuple[list[str], list[dict[str, object]]]:
        all_plus = next(
            case
            for case in self.payload["routing_cases"]
            if case["mode"] == "all_plus_exclusions"
        )
        identities = AGGREGATOR.expected_desktop_signed_bundle_identities(self.payload)
        managed_rules = [
            {
                "id": case["rule_id"],
                "version": str(case["rule_version"]),
                "configured_action": case["configured_action"],
                "effective_action": case["effective_action"],
            }
            for case in self.payload["rule_cases"]
            if case["rule_kind"] == "managed"
        ]
        custom_rules = [
            {
                "id": case["rule_id"],
                "version": case["rule_version"],
                "configured_action": case["configured_action"],
                "effective_action": case["effective_action"],
            }
            for case in self.payload["rule_cases"]
            if case["rule_kind"] == "custom"
        ]
        verified_rules = IMPORTER.expected_signed_rule_inventory(self.payload)
        bundles = []
        bundle_wires = []
        version_map: dict[tuple[str, str], str] = {}
        for identity in identities:
            policy = identity["policy_version"]
            old_bundle = identity["bundle_version"]
            is_safety = (policy, old_bundle) == (
                all_plus["policy_version"],
                all_plus["bundle_version"],
            )
            exclusions = (
                [
                    {"type": "host", "value": host}
                    for host in IMPORTER.DIRECT_HOSTS
                ]
                + [
                    {"type": "host", "value": "private.operator.example.internal"},
                    {"type": "path", "value": "/private/operator/safety"},
                ]
                if is_safety
                else []
            )
            wire = {
                "schema_version": 2,
                "bundle_version": "",
                "policy_version": policy,
                "assigned_role": "qa-role",
                "policies": [],
                "application_policy": {
                    "version": identity["application_policy_version"]
                },
                "managed_rule_pack_version": "qa-managed-v1",
                "managed_rules": managed_rules,
                "custom_rules": custom_rules,
                "traffic_modes": {
                    "macos": "all_plus_exclusions" if is_safety else "ai_only"
                },
                "traffic_exclusions": {"macos": exclusions},
            }
            preimage = json.dumps(wire, separators=(",", ":")).encode("utf-8")
            bundle = "pb_" + hashlib.sha256(preimage).hexdigest()[:32]
            wire["bundle_version"] = bundle
            signature = self.sign(
                proof_payload(self.tenant_id, self.device_id, policy, bundle)
            )
            proof = {
                "version": "1",
                "key_id": "prod-ed25519-key",
                "signature": base64.urlsafe_b64encode(signature)
                .rstrip(b"=")
                .decode("ascii"),
            }
            wire["evidence_proof"] = proof
            raw = json.dumps(wire, separators=(",", ":")).encode("utf-8")
            bundle_wires.append(
                base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
            )
            bundles.append(
                {
                    "policy_version": policy,
                    "bundle_version": bundle,
                    "application_policy_version": identity[
                        "application_policy_version"
                    ],
                    "traffic_mode_macos": wire["traffic_modes"]["macos"],
                    "traffic_exclusions_macos": exclusions,
                    "evidence_proof": proof,
                    "rules": verified_rules,
                    "wire_sha256": hashlib.sha256(raw).hexdigest(),
                }
            )
            version_map[(policy, old_bundle)] = bundle

        def update_version(value: dict[str, object]) -> None:
            key = (value.get("policy_version"), value.get("bundle_version"))
            if key in version_map:
                value["bundle_version"] = version_map[key]

        update_version(self.payload)
        for collection in (
            "browsers",
            "rule_cases",
            "application_policy_cases",
            "routing_cases",
        ):
            for case in self.payload[collection]:
                update_version(case)
        return bundle_wires, bundles

    @staticmethod
    def raw_event(projection: dict[str, object]) -> dict[str, object]:
        application = projection["application"]
        service_lookup = {
            IMPORTER.sha256_text("claude"): "claude",
            IMPORTER.sha256_text("qa-listed-application"): "qa-listed-application",
            "": "",
        }
        return {
            "request_id": projection["request_id"],
            "policy_version": projection["policy_version"],
            "bundle_version": projection["bundle_version"],
            "application_policy_version": application["application_policy_version"],
            "verdict": projection["verdict"],
            "status_code": projection["status_code"],
            "matched_rules": projection["matched_rule_ids"],
            "rule_outcomes": projection["rule_outcomes"],
            "application_id": service_lookup[application["service_id_sha256"]],
            "application_intent": application["intent"],
            "application_disposition": application["disposition"],
            "application_reason": application["reason_code"],
        }

    def raw_digests(self, values: dict[str, object]) -> dict[str, str]:
        return {
            name: IMPORTER.sha256_bytes(IMPORTER.canonical_json(value))
            for name, value in values.items()
        }

    def correlate(
        self,
        values: dict[str, object] | None = None,
        verified_bundles: list[dict[str, object]] | None = None,
    ):
        candidate = copy.deepcopy(values or self.values)
        verified = copy.deepcopy(verified_bundles or self.bundles)
        with mock.patch.object(
            IMPORTER, "validate_clean_checkout", return_value=self.tooling
        ), mock.patch.object(
            IMPORTER,
            "verify_evidence_proofs",
            return_value=(self.tooling, verified),
        ):
            return IMPORTER.correlate(candidate, self.raw_digests(candidate))

    def secure_tree(self) -> tuple[tempfile.TemporaryDirectory, Path, Path]:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        capture = root / "private-captures"
        output = root / "sanitized-output"
        capture.mkdir(mode=0o700)
        output.mkdir(mode=0o700)
        for name, value in self.values.items():
            path = capture / name
            path.write_bytes(IMPORTER.canonical_json(value))
            path.chmod(0o600)
        return temporary, capture, output

    def run_main(self, capture: Path, output: Path, *, same_output: bool = False) -> int:
        payload = output / "cases.json"
        receipt = payload if same_output else output / "desktop-activity-import.json"
        arguments = argparse.Namespace(
            capture_dir=capture,
            payload_output=payload,
            receipt_output=receipt,
        )
        with mock.patch.object(IMPORTER, "parse_args", return_value=arguments), mock.patch.object(
            IMPORTER, "validate_clean_checkout", return_value=self.tooling
        ), mock.patch.object(
            IMPORTER,
            "verify_evidence_proofs",
            return_value=(self.tooling, copy.deepcopy(self.bundles)),
        ):
            return IMPORTER.main()

    def test_valid_private_capture_emits_aggregator_verified_sanitized_evidence(self):
        _, capture, output = self.secure_tree()
        self.assertEqual(self.run_main(capture, output), 0)
        payload_path = output / "cases.json"
        receipt_path = output / "desktop-activity-import.json"
        payload = json.loads(payload_path.read_text(encoding="utf-8"))
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        serialized = payload_path.read_text(encoding="utf-8") + receipt_path.read_text(
            encoding="utf-8"
        )
        self.assertNotIn("private.operator.example.internal", serialized)
        self.assertNotIn("/private/operator/safety", serialized)
        safety = next(
            case
            for case in payload["routing_cases"]
            if case["mode"] == "all_plus_exclusions"
        )
        self.assertEqual(
            [item["value"] for item in safety["operator_safety_signed_exclusions"]],
            sorted(IMPORTER.DIRECT_HOSTS),
        )
        self.assertEqual(receipt["source_commit"], payload["source_commit"])
        for field, expected in self.tooling.items():
            self.assertEqual(receipt[field], expected)

        corpus = AGGREGATOR.expected_desktop_activity_corpus(
            payload, self.custom_by_taxonomy
        )
        self.assertEqual(
            payload["desktop_activity_corpus_sha256"],
            AGGREGATOR.canonical_json_sha256(corpus),
        )
        upstream_corpus = AGGREGATOR.expected_desktop_upstream_corpus(payload)
        metrics = {
            "desktop_activity_record_count": len(corpus),
            "desktop_activity_corpus_sha256": AGGREGATOR.canonical_json_sha256(
                corpus
            ),
            "desktop_upstream_candidate_count": len(upstream_corpus),
            "desktop_upstream_hit_count": sum(
                item["expected_hits"] for item in upstream_corpus
            ),
            "desktop_upstream_hit_corpus_sha256": (
                AGGREGATOR.canonical_json_sha256(upstream_corpus)
            ),
        }
        AGGREGATOR.validate_desktop_activity_import(
            receipt,
            payload,
            self.file_digest(payload_path),
            metrics,
        )

    def test_missing_and_swapped_raw_captures_are_rejected(self):
        for mutation in (
            "missing-local",
            "missing-upstream",
            "swapped-local-admin",
            "swapped-upstream-bundles",
        ):
            with self.subTest(mutation=mutation):
                _, capture, output = self.secure_tree()
                if mutation == "missing-local":
                    (capture / "local-activity.json").unlink()
                elif mutation == "missing-upstream":
                    (capture / "upstream-hits.json").unlink()
                else:
                    left, right = (
                        ("local-activity.json", "admin-activity-pages.json")
                        if mutation == "swapped-local-admin"
                        else ("upstream-hits.json", "signed-bundles.json")
                    )
                    staging = capture / "staging"
                    os.replace(capture / left, staging)
                    os.replace(capture / right, capture / left)
                    os.replace(staging, capture / right)
                self.assertEqual(self.run_main(capture, output), 1)
                self.assertFalse((output / "cases.json").exists())
                self.assertFalse((output / "desktop-activity-import.json").exists())

    def test_upstream_hits_require_complete_exact_windowed_destination_witnesses(self):
        mutations = {}
        missing = copy.deepcopy(self.values)
        missing["upstream-hits.json"]["hits"].pop()
        mutations["missing-hit"] = missing
        duplicate = copy.deepcopy(self.values)
        duplicate["upstream-hits.json"]["hits"].append(
            copy.deepcopy(duplicate["upstream-hits.json"]["hits"][0])
        )
        mutations["duplicate-hit"] = duplicate
        extra = copy.deepcopy(self.values)
        oracle = IMPORTER.expected_upstream_oracle(extra["draft-cases.json"])
        blocked = next(item for item in oracle if item["expected_hits"] == 0)
        extra["upstream-hits.json"]["hits"].append(
            {
                "request_id": blocked["request_id"],
                "timestamp": "2026-07-21T18:05:00Z",
                "destination_sha256": blocked["destination_sha256"],
            }
        )
        mutations["blocked-extra-hit"] = extra
        truncated = copy.deepcopy(self.values)
        truncated["upstream-hits.json"]["candidate_request_ids"].pop()
        mutations["truncated-query"] = truncated
        incomplete = copy.deepcopy(self.values)
        incomplete["upstream-hits.json"]["query_complete"] = False
        mutations["incomplete-query"] = incomplete
        stale = copy.deepcopy(self.values)
        stale["upstream-hits.json"]["hits"][0]["timestamp"] = (
            "2026-07-21T17:59:59Z"
        )
        mutations["stale-hit"] = stale
        foreign = copy.deepcopy(self.values)
        foreign["upstream-hits.json"]["hits"][0]["destination_sha256"] = "f" * 64
        mutations["foreign-destination"] = foreign
        for label, value in mutations.items():
            with self.subTest(label=label):
                with self.assertRaises(IMPORTER.ImportFailure):
                    self.correlate(value)

    def test_event_set_pagination_and_exact_decisions_are_fail_closed(self):
        mutations = {}
        missing = copy.deepcopy(self.values)
        missing["local-activity.json"]["events"].pop()
        mutations["missing-local-event"] = missing
        truncated = copy.deepcopy(self.values)
        truncated["admin-activity-pages.json"]["pages"][-1]["events"].pop()
        mutations["truncated-page"] = truncated
        duplicate_page = copy.deepcopy(self.values)
        duplicate_page["admin-activity-pages.json"]["pages"][1]["offset"] = 0
        mutations["duplicate-page-offset"] = duplicate_page
        for field, replacement in (
            ("verdict", "block"),
            ("matched_rules", []),
            ("application_reason", "forged-reason"),
        ):
            changed = copy.deepcopy(self.values)
            changed["admin-activity-pages.json"]["pages"][0]["events"][0][
                field
            ] = replacement
            mutations[f"admin-{field}"] = changed
        for label, value in mutations.items():
            with self.subTest(label=label):
                with self.assertRaises(IMPORTER.ImportFailure):
                    self.correlate(value)

    def test_operator_safety_signed_hosts_and_route_boundaries_are_required(self):
        safety_index = next(
            index
            for index, bundle in enumerate(self.bundles)
            if bundle["traffic_mode_macos"] == "all_plus_exclusions"
        )
        missing_bundles = copy.deepcopy(self.bundles)
        missing_bundles[safety_index]["traffic_exclusions_macos"] = [
            item
            for item in missing_bundles[safety_index]["traffic_exclusions_macos"]
            if item.get("value") != "openai.com"
        ]
        with self.assertRaises(IMPORTER.ImportFailure):
            self.correlate(verified_bundles=missing_bundles)
        wrong_rules = copy.deepcopy(self.bundles)
        wrong_rules[0]["rules"][0]["effective_action"] = (
            "block"
            if wrong_rules[0]["rules"][0]["effective_action"] == "monitor"
            else "monitor"
        )
        with self.assertRaises(IMPORTER.ImportFailure):
            self.correlate(verified_bundles=wrong_rules)
        wrong_route = copy.deepcopy(self.values)
        wrong_route["signed-bundles.json"]["route_oracle"][0]["route"] = "PROXY"
        with self.assertRaises(IMPORTER.ImportFailure):
            self.correlate(wrong_route)

    def test_real_ed25519_verifier_accepts_exact_tuple_and_rejects_forgery(self):
        tooling, verified = IMPORTER.verify_evidence_proofs(
            self.jwks, self.tenant_id, self.device_id, self.bundle_wires
        )
        self.assertEqual(tooling["go_version"], "go1.26.11")
        self.assertEqual(len(verified), len(self.bundle_wires))
        forged = copy.deepcopy(self.bundle_wires)
        raw = base64.urlsafe_b64decode(forged[0] + "=" * (-len(forged[0]) % 4))
        wire = json.loads(raw)
        wire["evidence_proof"]["signature"] = base64.urlsafe_b64encode(
            bytes(64)
        ).rstrip(b"=").decode("ascii")
        forged[0] = base64.urlsafe_b64encode(
            json.dumps(wire, separators=(",", ":")).encode("utf-8")
        ).rstrip(b"=").decode("ascii")
        with self.assertRaises(IMPORTER.ImportFailure):
            IMPORTER.verify_evidence_proofs(
                self.jwks, self.tenant_id, self.device_id, forged
            )
        tampered = copy.deepcopy(self.bundle_wires)
        safety_index = next(
            index
            for index, bundle in enumerate(self.bundles)
            if bundle["traffic_mode_macos"] == "all_plus_exclusions"
        )
        raw = base64.urlsafe_b64decode(
            tampered[safety_index] + "=" * (-len(tampered[safety_index]) % 4)
        )
        raw = raw.replace(b"private.operator.example.internal", b"forged.operator.example.internal")
        tampered[safety_index] = base64.urlsafe_b64encode(raw).rstrip(b"=").decode(
            "ascii"
        )
        with self.assertRaises(IMPORTER.ImportFailure):
            IMPORTER.verify_evidence_proofs(
                self.jwks, self.tenant_id, self.device_id, tampered
            )

    def test_capture_symlink_leaf_parent_owner_and_file_swap_are_rejected(self):
        _, capture, output = self.secure_tree()
        leaf_alias = capture.parent / "capture-alias"
        leaf_alias.symlink_to(capture, target_is_directory=True)
        self.assertEqual(self.run_main(leaf_alias, output), 1)

        _, capture_two, output_two = self.secure_tree()
        parent_alias = capture_two.parent / "private-parent-alias"
        parent_alias.symlink_to(capture_two.parent, target_is_directory=True)
        through_parent_alias = parent_alias / capture_two.name
        self.assertEqual(self.run_main(through_parent_alias, output_two), 1)

        with mock.patch.object(os, "geteuid", return_value=os.geteuid() + 1):
            with self.assertRaises(IMPORTER.ImportFailure):
                IMPORTER.load_capture_directory(capture_two)

        descriptor, _, _ = IMPORTER.open_absolute_directory(
            capture_two, "capture directory"
        )
        real_stat = os.stat
        call_count = 0

        def swap_after_read(path, *args, **kwargs):
            nonlocal call_count
            call_count += 1
            if call_count == 2:
                with (capture_two / "draft-cases.json").open("ab") as stream:
                    stream.write(b" ")
            return real_stat(path, *args, **kwargs)

        try:
            with mock.patch.object(os, "stat", side_effect=swap_after_read):
                with self.assertRaises(IMPORTER.ImportFailure):
                    IMPORTER.load_capture_file(descriptor, "draft-cases.json")
        finally:
            os.close(descriptor)

    def test_output_alias_symlink_parent_and_partial_write_are_fail_closed(self):
        _, capture, output = self.secure_tree()
        self.assertEqual(self.run_main(capture, output, same_output=True), 1)

        _, capture_two, output_two = self.secure_tree()
        real_output = output_two.parent / "real-output"
        real_output.mkdir(mode=0o700)
        output_two.rmdir()
        output_two.symlink_to(real_output, target_is_directory=True)
        self.assertEqual(self.run_main(capture_two, output_two), 1)

        _, capture_three, output_three = self.secure_tree()
        moved_output = output_three.parent / "moved-output"
        attacker_output = output_three.parent / "attacker-output"
        attacker_output.mkdir(mode=0o700)
        original_write = IMPORTER.write_exclusive_at
        write_count = 0

        def swap_parent_after_second_write(directory_fd, filename, value):
            nonlocal write_count
            identity = original_write(directory_fd, filename, value)
            write_count += 1
            if write_count == 2:
                output_three.rename(moved_output)
                output_three.symlink_to(attacker_output, target_is_directory=True)
            return identity

        with mock.patch.object(
            IMPORTER,
            "write_exclusive_at",
            side_effect=swap_parent_after_second_write,
        ):
            self.assertEqual(self.run_main(capture_three, output_three), 1)
        self.assertEqual(list(moved_output.iterdir()), [])
        self.assertEqual(list(attacker_output.iterdir()), [])

        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        parent = Path(temporary.name).resolve()
        parent.chmod(0o700)
        descriptor, _, _ = IMPORTER.open_secure_output_parent(
            parent / "partial.json", "test output"
        )
        try:
            with mock.patch.object(os, "fsync", side_effect=OSError("synthetic write failure")):
                with self.assertRaises(OSError):
                    IMPORTER.write_exclusive_at(descriptor, "partial.json", {"ok": True})
            self.assertFalse((parent / "partial.json").exists())
        finally:
            os.close(descriptor)

    def test_output_directory_descriptor_prevents_parent_path_swap(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        original = root / "original"
        moved = root / "moved"
        attacker = root / "attacker"
        original.mkdir(mode=0o700)
        attacker.mkdir(mode=0o700)
        descriptor, identity, _ = IMPORTER.open_secure_output_parent(
            original / "receipt.json", "test output"
        )
        try:
            original.rename(moved)
            original.symlink_to(attacker, target_is_directory=True)
            with self.assertRaises(IMPORTER.ImportFailure):
                IMPORTER.require_output_parent_identity(
                    original / "receipt.json", identity, "test output"
                )
            IMPORTER.write_exclusive_at(descriptor, "receipt.json", {"safe": True})
        finally:
            os.close(descriptor)
        self.assertTrue((moved / "receipt.json").is_file())
        self.assertFalse((attacker / "receipt.json").exists())


if __name__ == "__main__":
    unittest.main()
