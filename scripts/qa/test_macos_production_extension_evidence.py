from __future__ import annotations

import copy
import datetime as dt
import hashlib
import importlib.util
import json
import os
import subprocess
import tempfile
import textwrap
import unittest
import uuid
from pathlib import Path
from unittest import mock


SCRIPT = Path(__file__).with_name("macos-production-extension-evidence.py")
SPEC = importlib.util.spec_from_file_location("macos_production_extension_evidence", SCRIPT)
assert SPEC and SPEC.loader
EVIDENCE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(EVIDENCE)
REAL_VALIDATE_CLEAN_CHECKOUT = EVIDENCE.validate_clean_checkout

AGGREGATOR_PATH = Path(__file__).resolve().parents[2] / "deployments/macos/aggregate-qualification.py"
AGGREGATOR_SPEC = importlib.util.spec_from_file_location(
    "aggregate_macos_qualification_for_extension_generator", AGGREGATOR_PATH
)
assert AGGREGATOR_SPEC and AGGREGATOR_SPEC.loader
AGGREGATOR = importlib.util.module_from_spec(AGGREGATOR_SPEC)
AGGREGATOR_SPEC.loader.exec_module(AGGREGATOR)


FIXTURE_SIGNER_SOURCE = r'''
package main

import (
    "crypto/ed25519"
    "crypto/sha256"
    "encoding/base64"
    "encoding/binary"
    "encoding/hex"
    "encoding/json"
    "fmt"
    "os"
)

const proofDomain = "WCF_EVIDENCE_PROOF_V1"

type input struct {
    AppID string `json:"app_id"`
    TenantID string `json:"tenant_id"`
    Items []item `json:"items"`
}
type item struct {
    ProfileIndex int `json:"profile_index"`
    Phase string `json:"phase"`
    DeviceID string `json:"device_id"`
    PolicyVersion string `json:"policy_version"`
    ApplicationPolicyVersion string `json:"application_policy_version"`
    ManagedRules []map[string]any `json:"managed_rules"`
    CustomRules []map[string]any `json:"custom_rules"`
}
type proof struct { Version string `json:"version"`; KeyID string `json:"key_id"`; Signature string `json:"signature"` }
type payload struct {
    AppID string `json:"app_id"`
    Version string `json:"version"`
    BundleVersion string `json:"bundle_version"`
    PolicyVersion string `json:"policy_version"`
    AssignedRole string `json:"assigned_role"`
    Rules string `json:"rules"`
    CompiledRules any `json:"compiled_rules"`
    Roles any `json:"roles"`
    Adapters any `json:"adapters"`
    Normalizer any `json:"normalizer"`
    ApplicationPolicy any `json:"application_policy"`
    ManagedRulePackVersion string `json:"managed_rule_pack_version"`
    ManagedRules any `json:"managed_rules"`
    CustomRules any `json:"custom_rules"`
    EvidenceProof *proof `json:"evidence_proof,omitempty"`
}
type envelope struct { AppID string `json:"app_id"`; Version string `json:"version"`; KeyID string `json:"key_id"`; SignedPayload string `json:"signed_payload"`; Signature string `json:"signature"`; Rules string `json:"rules"` }
type outputItem struct { ProfileIndex int `json:"profile_index"`; Phase string `json:"phase"`; PolicyVersion string `json:"policy_version"`; BundleVersion string `json:"bundle_version"`; ApplicationPolicyVersion string `json:"application_policy_version"`; EvidenceProof proof `json:"evidence_proof"`; Envelope envelope `json:"envelope"` }

func preimage(tenant, device, policy, bundle string) []byte {
    out := []byte(proofDomain)
    var length [4]byte
    for _, value := range []string{tenant, device, "sb", policy, bundle} {
        binary.BigEndian.PutUint32(length[:], uint32(len(value)))
        out = append(out, length[:]...)
        out = append(out, value...)
    }
    return out
}

func main() {
    var in input
    if err := json.NewDecoder(os.Stdin).Decode(&in); err != nil { panic(err) }
    seed := sha256.Sum256([]byte("WCF Python extension evidence fixture signer; never production"))
    private := ed25519.NewKeyFromSeed(seed[:])
    public := private.Public().(ed25519.PublicKey)
    keyID := "fixture-sensor-key"
    items := make([]outputItem, 0, len(in.Items))
    for _, spec := range in.Items {
        compiled := make([]map[string]any, 0, len(spec.ManagedRules)+len(spec.CustomRules))
        for _, control := range append(append([]map[string]any{}, spec.ManagedRules...), spec.CustomRules...) {
            compiled = append(compiled, map[string]any{
                "id": control["id"], "pattern": "fixture", "severity": "high", "action": "block",
            })
        }
        value := payload{
            AppID: in.AppID, PolicyVersion: spec.PolicyVersion, AssignedRole: "default",
            Rules: base64.StdEncoding.EncodeToString([]byte("rules: []\n")),
            CompiledRules: map[string]any{"regex": compiled, "combos": []any{}},
            Roles: []any{map[string]any{"name":"default","sensitive":false}},
            Adapters: map[string]any{"ai_domains":[]string{"qa.invalid"}},
            Normalizer: map[string]any{"lowercase":true,"confusables":map[string]string{"é":"e"}},
            ApplicationPolicy: map[string]any{"version":spec.ApplicationPolicyVersion,"mode":"monitor_only","services":[]any{}},
            ManagedRulePackVersion: "1", ManagedRules: spec.ManagedRules, CustomRules: spec.CustomRules,
        }
        versionSeed, _ := json.Marshal(value)
        digest := sha256.Sum256(versionSeed)
        value.Version = hex.EncodeToString(digest[:])[:16]
        value.BundleVersion = "sb_" + hex.EncodeToString(digest[:16])
        evidence := proof{Version:"1", KeyID:keyID, Signature:base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, preimage(in.TenantID, spec.DeviceID, value.PolicyVersion, value.BundleVersion)))}
        value.EvidenceProof = &evidence
        signedPayload, _ := json.Marshal(value)
        signedDigest := sha256.Sum256(signedPayload)
        env := envelope{AppID:in.AppID,Version:value.Version,KeyID:keyID,SignedPayload:base64.StdEncoding.EncodeToString(signedPayload),Signature:base64.StdEncoding.EncodeToString(ed25519.Sign(private,signedDigest[:])),Rules:value.Rules}
        items = append(items, outputItem{ProfileIndex:spec.ProfileIndex,Phase:spec.Phase,PolicyVersion:value.PolicyVersion,BundleVersion:value.BundleVersion,ApplicationPolicyVersion:spec.ApplicationPolicyVersion,EvidenceProof:evidence,Envelope:env})
    }
    result := map[string]any{"jwks":map[string]any{"keys":[]any{map[string]any{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig","kid":keyID,"x":base64.RawURLEncoding.EncodeToString(public)}}},"items":items}
    if err := json.NewEncoder(os.Stdout).Encode(result); err != nil { panic(err) }
    fmt.Fprint(os.Stderr, "")
}
'''


def sign_fixture_bundles(specification: dict) -> dict:
    with tempfile.TemporaryDirectory() as temporary:
        source = Path(temporary) / "main.go"
        source.write_text(textwrap.dedent(FIXTURE_SIGNER_SOURCE), encoding="utf-8")
        environment = os.environ.copy()
        environment.update(
            {"GOTOOLCHAIN": EVIDENCE.EXACT_GO_VERSION, "GOENV": "off", "GOWORK": "off", "CGO_ENABLED": "0"}
        )
        result = subprocess.run(
            ["go", "run", source],
            input=json.dumps(specification, separators=(",", ":")),
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
            env=environment,
            timeout=120,
        )
    return json.loads(result.stdout)


class ProductionExtensionEvidenceTests(unittest.TestCase):
    _fixture_cache: dict[str, dict] | None = None

    def setUp(self):
        def current_source_identity(_source_commit):
            bindings = []
            for relative in (
                *EVIDENCE.PROTECTED_TOOL_PATHS,
                *EVIDENCE.VERIFIER_REPOSITORY_DEPENDENCIES,
            ):
                digest, _ = EVIDENCE.exact_source_file(
                    EVIDENCE.REPO_ROOT / relative, f"test source {relative}"
                )
                bindings.append({"path": relative, "sha256": digest})
            return EVIDENCE.source_identity_from_bindings(bindings)

        self.clean_checkout_patch = mock.patch.object(
            EVIDENCE,
            "validate_clean_checkout",
            side_effect=current_source_identity,
        )
        self.clean_checkout_patch.start()
        self.addCleanup(self.clean_checkout_patch.stop)

    def stable_uuid(self, label: str) -> str:
        return str(uuid.UUID(bytes=hashlib.sha256(label.encode()).digest()[:16]))

    def fixture(self) -> dict[str, dict]:
        if self.__class__._fixture_cache is not None:
            return copy.deepcopy(self.__class__._fixture_cache)
        tenant_id = "production-qa-tenant"
        app_id = "fixture-production-app-id"
        extension_version = "0.2.0"
        extension_id = "abcdefghijklmnopabcdefghijklmnop"
        run_profiles = []
        uploads = []
        audit_records = []
        activity_events = []
        timestamp_sequence = 0

        for profile_index in (1, 2):
            profile_identity = f"Chrome Production QA Profile {profile_index}"
            device_id = f"production-extension-device-{profile_index}"
            identities = []
            identity_by_phase = {}
            for phase_index, phase in enumerate(EVIDENCE.EXPECTED_PHASES, start=1):
                policy_version = (
                    f"pv_{(profile_index - 1) * len(EVIDENCE.EXPECTED_PHASES) + phase_index}_"
                    + hashlib.sha256(
                        f"p{profile_index}-{phase}-policy".encode()
                    ).hexdigest()[:16]
                )
                identity = {
                    "phase": phase,
                    "policy_version": policy_version,
                    "bundle_version": "sb_"
                    + hashlib.sha256(f"p{profile_index}-{phase}".encode()).hexdigest()[:32],
                    "application_policy_version": policy_version
                    + ".apps_"
                    + hashlib.sha256(
                        f"p{profile_index}-{phase}-apps".encode()
                    ).hexdigest()[:12],
                }
                identities.append(identity)
                identity_by_phase[phase] = (
                    identity["policy_version"],
                    identity["bundle_version"],
                )

            receipt_sets = {"receipts": [], "phase_receipts": []}
            profile_sensor_events = []
            application_versions = {
                identity["phase"]: identity["application_policy_version"]
                for identity in identities
            }

            def application(phase, service, intent, disposition, reason):
                return {
                    "application_policy_version": application_versions[phase],
                    "service_id": service,
                    "intent": intent,
                    "disposition": disposition,
                    "reason_code": reason,
                }

            empty_application = {
                "application_policy_version": "",
                "service_id": "",
                "intent": "",
                "disposition": "",
                "reason_code": "",
            }

            def outcome(rule_id, configured, effective):
                return {
                    "rule_id": rule_id,
                    "rule_version": "1",
                    "configured_action": configured,
                    "effective_action": effective,
                    "outcome": effective,
                    "override_applied": configured != effective,
                }

            case_specs = [
                {
                    "field": "receipts",
                    "phase": "initial",
                    "case_id": "baseline",
                    "taxonomy": "baseline",
                    "rule_id": "",
                    "observed_action": "allow",
                    "sensor_count": 1,
                    "outcomes": [],
                    "application": empty_application,
                }
            ]
            for rule_number in range(1, 52):
                rule_id = f"R-EN-PI-{rule_number:03d}"
                action = "monitor" if rule_number <= 18 else "block"
                case_specs.extend(
                    [
                        {
                            "field": "receipts",
                            "phase": "initial",
                            "case_id": rule_id,
                            "taxonomy": "managed_positive",
                            "rule_id": rule_id,
                            "observed_action": "allow" if action == "monitor" else "block",
                            "sensor_count": 2,
                            "outcomes": [outcome(rule_id, action, action)],
                            "application": application(
                                "initial",
                                "claude",
                                "inherit",
                                "monitor",
                                "application_monitor_only",
                            ),
                        },
                        {
                            "field": "receipts",
                            "phase": "initial",
                            "case_id": rule_id + "-near-miss",
                            "taxonomy": "managed_near_miss",
                            "rule_id": rule_id,
                            "observed_action": "allow",
                            "sensor_count": 1,
                            "outcomes": [],
                            "application": empty_application,
                        },
                    ]
                )
            for rule_number in range(1, 8):
                rule_id = f"custom-rule-{rule_number:03d}"
                case_id = f"custom-case-{rule_number:03d}"
                case_specs.extend(
                    [
                        {
                            "field": "receipts",
                            "phase": "initial",
                            "case_id": case_id,
                            "taxonomy": "custom_positive",
                            "rule_id": rule_id,
                            "observed_action": "block",
                            "sensor_count": 2,
                            "outcomes": [outcome(rule_id, "block", "block")],
                            "application": application(
                                "initial",
                                "claude",
                                "inherit",
                                "monitor",
                                "application_monitor_only",
                            ),
                        },
                        {
                            "field": "receipts",
                            "phase": "initial",
                            "case_id": case_id + "-near-miss",
                            "taxonomy": "custom_near_miss",
                            "rule_id": rule_id,
                            "observed_action": "allow",
                            "sensor_count": 1,
                            "outcomes": [],
                            "application": empty_application,
                        },
                    ]
                )
            for control_index, taxonomy in enumerate(
                (
                    "application_facet_control",
                    "role_facet_control",
                    "data_classification_facet_control",
                    "exception_bypass",
                ),
                start=1,
            ):
                case_specs.append(
                    {
                        "field": "receipts",
                        "phase": "initial",
                        "case_id": f"control-{control_index}",
                        "taxonomy": taxonomy,
                        "rule_id": f"custom-rule-{control_index:03d}",
                        "observed_action": "allow",
                        "sensor_count": 1,
                        "outcomes": [],
                        "application": empty_application,
                    }
                )
            monitor_application = application(
                "rule-controls",
                "claude",
                "inherit",
                "monitor",
                "application_monitor_only",
            )
            case_specs.extend(
                [
                    {
                        "field": "phase_receipts",
                        "phase": "monitor",
                        "case_id": "phase-monitor-unlisted",
                        "taxonomy": "application_policy",
                        "rule_id": "application-policy",
                        "observed_action": "allow",
                        "sensor_count": 1,
                        "outcomes": [],
                        "application": application(
                            "monitor", "", "inherit", "monitor", "application_monitor_only"
                        ),
                    },
                    {
                        "field": "phase_receipts",
                        "phase": "denylist",
                        "case_id": "phase-denylist-navigation",
                        "taxonomy": "application_policy",
                        "rule_id": "application-policy",
                        "observed_action": "block",
                        "sensor_count": 1,
                        "outcomes": [],
                        "application": application(
                            "denylist", "claude", "block", "block", "application_denylisted"
                        ),
                    },
                    {
                        "field": "phase_receipts",
                        "phase": "allowlist",
                        "case_id": "phase-allowlist-navigation",
                        "taxonomy": "application_policy",
                        "rule_id": "application-policy",
                        "observed_action": "block",
                        "sensor_count": 1,
                        "outcomes": [],
                        "application": application(
                            "allowlist", "", "inherit", "block", "application_not_allowlisted"
                        ),
                    },
                    {
                        "field": "phase_receipts",
                        "phase": "allowlist",
                        "case_id": "phase-allowlist-claude",
                        "taxonomy": "application_policy",
                        "rule_id": "application-policy",
                        "observed_action": "allow",
                        "sensor_count": 1,
                        "outcomes": [],
                        "application": application(
                            "allowlist", "claude", "allow", "allow", "application_allowlisted"
                        ),
                    },
                    {
                        "field": "phase_receipts",
                        "phase": "rule-controls",
                        "case_id": "phase-control-disabled-managed",
                        "taxonomy": "rule_control",
                        "rule_id": "R-EN-PI-001",
                        "observed_action": "allow",
                        "sensor_count": 1,
                        "outcomes": [],
                        "application": monitor_application,
                    },
                    {
                        "field": "phase_receipts",
                        "phase": "rule-controls",
                        "case_id": "phase-control-monitor-to-block",
                        "taxonomy": "rule_control",
                        "rule_id": "R-EN-PI-002",
                        "observed_action": "block",
                        "sensor_count": 2,
                        "outcomes": [outcome("R-EN-PI-002", "monitor", "block")],
                        "application": monitor_application,
                    },
                    {
                        "field": "phase_receipts",
                        "phase": "rule-controls",
                        "case_id": "phase-control-cross-source-priority",
                        "taxonomy": "rule_control",
                        "rule_id": "R-EN-PI-002",
                        "observed_action": "allow",
                        "sensor_count": 2,
                        "outcomes": [
                            outcome("custom-rule-001", "monitor", "monitor"),
                            outcome("R-EN-PI-002", "monitor", "block"),
                        ],
                        "application": monitor_application,
                    },
                    {
                        "field": "phase_receipts",
                        "phase": "rule-controls",
                        "case_id": "phase-control-block-before-monitor",
                        "taxonomy": "rule_control",
                        "rule_id": "R-EN-PI-003",
                        "observed_action": "block",
                        "sensor_count": 2,
                        "outcomes": [
                            outcome("custom-rule-002", "block", "block"),
                            outcome("R-EN-PI-003", "monitor", "monitor"),
                        ],
                        "application": monitor_application,
                    },
                    {
                        "field": "phase_receipts",
                        "phase": "rule-controls",
                        "case_id": "phase-control-lexical-id-tie",
                        "taxonomy": "rule_control",
                        "rule_id": "custom-rule-003",
                        "observed_action": "block",
                        "sensor_count": 2,
                        "outcomes": [
                            outcome("custom-rule-003", "block", "block"),
                            outcome("custom-rule-004", "block", "block"),
                        ],
                        "application": monitor_application,
                    },
                ]
            )
            self.assertEqual(len(case_specs), 130)
            for ordinal, spec in enumerate(case_specs):
                field = spec["field"]
                field_index = len(receipt_sets[field]) + 1
                phase = spec["phase"]
                policy_version, bundle_version = identity_by_phase[phase]
                observed_action = spec["observed_action"]
                sensor_count = spec["sensor_count"]
                rule_id = spec["rule_id"]
                expected_application = spec["application"]
                expected_rule_outcomes = spec["outcomes"]
                expected_matched_rule_ids = (
                    ["application-policy"]
                    if expected_application["disposition"] in {"monitor", "block"}
                    else []
                ) + [
                    outcome["rule_id"] for outcome in expected_rule_outcomes
                ]
                sensor_ids = []
                if sensor_count == 2:
                    event_types = ["discovery", observed_action]
                elif any(expected_application.values()):
                    event_types = [observed_action]
                else:
                    event_types = ["discovery"] if observed_action == "allow" else ["block"]
                for event_offset, event_type in enumerate(event_types):
                    raw_event_id = self.stable_uuid(
                        f"sensor-p{profile_index}-receipt-{ordinal}-event-{event_offset}"
                    )
                    sensor_ids.append(raw_event_id)
                    timestamp_sequence += 1
                    event_time = dt.datetime(2026, 7, 20, tzinfo=dt.timezone.utc) + dt.timedelta(
                        seconds=timestamp_sequence
                    )
                    raw_event = {
                        "id": raw_event_id,
                        "type": event_type,
                        "domain": "qa.invalid",
                        "timestamp": event_time.isoformat().replace("+00:00", "Z"),
                        "tenant": tenant_id,
                        "device_id": device_id,
                        "verdict": "block" if event_type == "block" else "allow",
                        "rule_ids": []
                        if event_type == "discovery"
                        else [outcome["rule_id"] for outcome in expected_rule_outcomes],
                    }
                    if event_type != "discovery":
                        raw_event.update(
                            {
                                "policy_version": policy_version,
                                "bundle_version": bundle_version,
                                "evidence_proof": {"surface": "sb", "fixture": True},
                                "rule_outcomes": expected_rule_outcomes,
                                "application_policy_version": expected_application[
                                    "application_policy_version"
                                ],
                                "application_id": expected_application["service_id"],
                                "application_intent": expected_application["intent"],
                                "application_disposition": expected_application[
                                    "disposition"
                                ],
                                "application_reason": expected_application["reason_code"],
                            }
                        )
                        if event_type == "block":
                            raw_event.update(
                                {
                                    "host": "qa.invalid",
                                    "path": "/extension-qualification",
                                    "status_code": 403,
                                    "version": extension_version,
                                }
                            )
                    profile_sensor_events.append(raw_event)
                    audit_records.append(
                        {
                            "id": raw_event_id,
                            "ts": (event_time + dt.timedelta(milliseconds=5))
                            .isoformat(timespec="milliseconds")
                            .replace("+00:00", "Z"),
                            "tenant": tenant_id,
                            "auth_method": "sensor-jwt",
                            "policy_version": policy_version
                            if event_type != "discovery"
                            else "sensor-v1",
                            "catalog_version": bundle_version
                            if event_type != "discovery"
                            else "sensor-v1",
                            "detection_verdict": "unverified",
                            "detection_rules_matched": raw_event["rule_ids"],
                            "verdict": "observe",
                            "verdict_source": "sensor_unverified",
                        }
                    )

                usage_request_id = None
                if observed_action == "allow":
                    usage_request_id = self.stable_uuid(
                        f"usage-p{profile_index}-receipt-{ordinal}"
                    )
                    activity_request_id = usage_request_id
                    activity_verdict = (
                        "monitor"
                        if expected_application["disposition"] == "monitor"
                        else "allow"
                    )
                    activity_status = 200
                else:
                    activity_request_id = sensor_ids[-1]
                    activity_verdict = "block"
                    activity_status = 403
                activity_application = (
                    empty_application
                    if expected_application["disposition"] == "allow"
                    else expected_application
                )
                activity_events.append(
                    {
                        "request_id": activity_request_id,
                        "device_id": device_id,
                        "tenant_id": tenant_id,
                        "source": "extension",
                        "timestamp": (event_time + dt.timedelta(milliseconds=10))
                        .isoformat(timespec="milliseconds")
                        .replace("+00:00", "Z"),
                        "version": extension_version,
                        "policy_version": policy_version,
                        "bundle_version": bundle_version,
                        "verdict": activity_verdict,
                        "status_code": activity_status,
                        "matched_rules": expected_matched_rule_ids,
                        "rule_outcomes": expected_rule_outcomes,
                        "application_policy_version": activity_application[
                            "application_policy_version"
                        ],
                        "application_id": activity_application["service_id"],
                        "application_intent": activity_application["intent"],
                        "application_disposition": activity_application["disposition"],
                        "application_reason": activity_application["reason_code"],
                        "user_prompt": "",
                        "ai_response": "",
                    }
                )
                receipt_sets[field].append(
                    {
                        "observation_id": self.stable_uuid(
                            f"case-p{profile_index}-{field}-{field_index}"
                        ),
                        "case_id": spec["case_id"],
                        "taxonomy": spec["taxonomy"],
                        "rule_id": rule_id,
                        "input_sha256": hashlib.sha256(
                            f"input-{field}-{field_index}".encode()
                        ).hexdigest(),
                        "policy_phase": phase,
                        "sensor_event_ids": sensor_ids,
                        "usage_request_id": usage_request_id,
                        "expected_matched_rule_ids": expected_matched_rule_ids,
                        "expected_rule_outcomes": expected_rule_outcomes,
                        "expected_application": expected_application,
                    }
                )

            for batch_index, start in enumerate(range(0, len(profile_sensor_events), 100), start=1):
                batch = profile_sensor_events[start : start + 100]
                uploads.append(
                    {
                        "capture_id": self.stable_uuid(
                            f"upload-p{profile_index}-batch-{batch_index}"
                        ),
                        "profile_index": profile_index,
                        "request_path": "/v1/sensor/events",
                        "method": "POST",
                        "request_body": {"schema_version": 2, "events": batch},
                        "response_status": 200,
                        "response_body": {
                            "schema_version": 2,
                            "accepted": len(batch),
                            "rejected": 0,
                        },
                    }
                )
            run_profiles.append(
                {
                    "profile_index": profile_index,
                    "profile_identity": profile_identity,
                    "device_id": device_id,
                    "installation": {
                        "observation_id": self.stable_uuid(f"install-p{profile_index}"),
                        "profile_identity": profile_identity,
                        "extension_id": extension_id,
                        "extension_version": extension_version,
                        "method": "macos-ui",
                        "developer_mode": True,
                        "loaded_from_unpacked": True,
                    },
                    "restart": {
                        "observation_id": self.stable_uuid(f"restart-p{profile_index}"),
                        "profile_identity": profile_identity,
                        "extension_id": extension_id,
                        "extension_version": extension_version,
                        "browser_restarted": True,
                        "extension_loaded": True,
                    },
                    "policy_identities": identities,
                    **receipt_sets,
                }
            )

        audit_pages = []
        audit_size = 100
        for page_number, start in enumerate(range(0, len(audit_records), audit_size), start=1):
            records = audit_records[start : start + audit_size]
            audit_pages.append(
                {
                    "request_path": "/api/dashboard/decisions",
                    "query": {
                        "tenant": tenant_id,
                        "from": "2026-07-19T23:59:00Z",
                        "to": "2026-07-20T01:00:00Z",
                        "page": page_number,
                        "size": audit_size,
                    },
                    "response": {
                        "records": records,
                        "total": len(audit_records),
                        "page": page_number,
                        "size": audit_size,
                    },
                }
            )
        activity_page = {
            "request_path": "/api/admin/activity",
            "query": {
                "tenant_id": tenant_id,
                "source": "extension",
                "offset": 0,
                "limit": 500,
            },
            "response": {
                "events": activity_events,
                "total": len(activity_events),
                "matched_total": len(activity_events),
                "all_total": len(activity_events),
                "history_scope": "current_gateway_process",
                "buffer_limit": 1000,
                "filters": {"sources": ["extension"]},
            },
        }
        sensor_by_id = {
            event["id"]: event
            for upload in uploads
            for event in upload["request_body"]["events"]
        }
        audit_by_id = {record["id"]: record for record in audit_records}
        activity_by_id = {event["request_id"]: event for event in activity_events}

        signing_items = []
        for profile in run_profiles:
            base_controls = {}
            for receipt in profile["receipts"]:
                for rule_outcome in receipt["expected_rule_outcomes"]:
                    base_controls[rule_outcome["rule_id"]] = {
                        "id": rule_outcome["rule_id"],
                        "version": rule_outcome["rule_version"],
                        "status": "active",
                        "configured_action": rule_outcome["configured_action"],
                        "effective_action": rule_outcome["effective_action"],
                        "override_locked": False,
                        "priority": 100,
                    }
            self.assertEqual(
                len([rule_id for rule_id in base_controls if rule_id.startswith("R-EN-")]),
                51,
            )
            self.assertEqual(
                len([rule_id for rule_id in base_controls if rule_id.startswith("custom-")]),
                7,
            )
            for identity in profile["policy_identities"]:
                controls = copy.deepcopy(base_controls)
                if identity["phase"] == "rule-controls":
                    controls["R-EN-PI-001"]["status"] = "disabled"
                    controls["R-EN-PI-002"].update(
                        configured_action="monitor", effective_action="block", priority=20
                    )
                    controls["R-EN-PI-003"].update(
                        configured_action="monitor", effective_action="monitor", priority=20
                    )
                    controls["custom-rule-001"].update(
                        configured_action="monitor", effective_action="monitor", priority=10
                    )
                    controls["custom-rule-002"].update(
                        configured_action="block", effective_action="block", priority=10
                    )
                    controls["custom-rule-003"].update(
                        configured_action="block", effective_action="block", priority=10
                    )
                    controls["custom-rule-004"].update(
                        configured_action="block", effective_action="block", priority=10
                    )
                signing_items.append(
                    {
                        "profile_index": profile["profile_index"],
                        "phase": identity["phase"],
                        "device_id": profile["device_id"],
                        "policy_version": identity["policy_version"],
                        "application_policy_version": identity[
                            "application_policy_version"
                        ],
                        "managed_rules": sorted(
                            (
                                control
                                for rule_id, control in controls.items()
                                if rule_id.startswith("R-EN-")
                            ),
                            key=lambda item: item["id"],
                        ),
                        "custom_rules": sorted(
                            (
                                control
                                for rule_id, control in controls.items()
                                if rule_id.startswith("custom-")
                            ),
                            key=lambda item: item["id"],
                        ),
                    }
                )
        signed = sign_fixture_bundles(
            {"app_id": app_id, "tenant_id": tenant_id, "items": signing_items}
        )
        signed_by_key = {
            (item["profile_index"], item["phase"]): item
            for item in signed["items"]
        }

        browser_results = []
        usage_uploads = []
        upstream_hits = []
        for profile in run_profiles:
            profile_index = profile["profile_index"]
            identity_by_phase = {
                identity["phase"]: identity
                for identity in profile["policy_identities"]
            }
            for phase, identity in identity_by_phase.items():
                signed_item = signed_by_key[(profile_index, phase)]
                identity["bundle_version"] = signed_item["bundle_version"]
            for field in ("receipts", "phase_receipts"):
                for receipt in profile[field]:
                    phase = receipt["policy_phase"]
                    identity = identity_by_phase[phase]
                    signed_item = signed_by_key[(profile_index, phase)]
                    raw_events = [sensor_by_id[event_id] for event_id in receipt["sensor_event_ids"]]
                    for event in raw_events:
                        if event["type"] == "discovery":
                            continue
                        event["policy_version"] = identity["policy_version"]
                        event["bundle_version"] = identity["bundle_version"]
                        event["application_policy_version"] = identity[
                            "application_policy_version"
                        ]
                        event["evidence_proof"] = signed_item["evidence_proof"]
                        audit_by_id[event["id"]]["policy_version"] = identity[
                            "policy_version"
                        ]
                        audit_by_id[event["id"]]["catalog_version"] = identity[
                            "bundle_version"
                        ]

                    times = [
                        dt.datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
                        for event in raw_events
                    ]
                    started = min(times) - dt.timedelta(milliseconds=50)
                    completed = max(times) + dt.timedelta(milliseconds=50)
                    case_token = self.stable_uuid(
                        f"browser-token-p{profile_index}-{field}-{receipt['case_id']}"
                    )
                    controlled_path = EVIDENCE.CONTROLLED_PATH_PREFIX + case_token
                    observed_action = EVIDENCE.receipt_expected_action(receipt)
                    browser_observation_id = self.stable_uuid(
                        f"browser-observation-p{profile_index}-{field}-{receipt['case_id']}"
                    )
                    browser_results.append(
                        {
                            "observation_id": browser_observation_id,
                            "profile_index": profile_index,
                            "case_observation_id": receipt["observation_id"],
                            "case_id": receipt["case_id"],
                            "case_token": case_token,
                            "input_sha256": receipt["input_sha256"],
                            "browser_name": "Google Chrome",
                            "browser_profile_identity": profile["profile_identity"],
                            "extension_id": profile["installation"]["extension_id"],
                            "extension_version": extension_version,
                            "controlled_host": "qa.invalid",
                            "controlled_path": controlled_path,
                            "started_at": started.isoformat(timespec="milliseconds").replace(
                                "+00:00", "Z"
                            ),
                            "completed_at": completed.isoformat(
                                timespec="milliseconds"
                            ).replace("+00:00", "Z"),
                            "observed_action": observed_action,
                            "result": "extension_intercepted"
                            if observed_action == "block"
                            else "controlled_response_completed",
                            "block_surface": "submission_intercepted"
                            if observed_action == "block"
                            else "none",
                            "response_status": 0 if observed_action == "block" else 200,
                            "chrome_outcome_observed": True,
                        }
                    )
                    activity_id = (
                        receipt["sensor_event_ids"][-1]
                        if observed_action == "block"
                        else receipt["usage_request_id"]
                    )
                    activity = activity_by_id[activity_id]
                    activity.update(
                        {
                            "policy_version": identity["policy_version"],
                            "bundle_version": identity["bundle_version"],
                            "provider": "qa.invalid",
                            "host": "qa.invalid",
                            "path": controlled_path,
                            "evidence_trust": "client_reported_policy_verified",
                        }
                    )
                    if observed_action == "block":
                        block_event = next(
                            event for event in raw_events if event["type"] == "block"
                        )
                        block_event["host"] = "qa.invalid"
                        block_event["path"] = controlled_path
                    else:
                        expected_application = receipt["expected_application"]
                        expected_verdict = (
                            "monitor"
                            if expected_application["disposition"] == "monitor"
                            or any(
                                outcome["outcome"] == "monitor"
                                for outcome in receipt["expected_rule_outcomes"]
                            )
                            else "allow"
                        )
                        usage_request = {
                            "usage_schema_version": 2,
                            "request_id": receipt["usage_request_id"],
                            "device_id": profile["device_id"],
                            "hostname": "fixture-mac",
                            "username": "qa@example.invalid",
                            "app_id": app_id,
                            "source": "extension",
                            "version": extension_version,
                            "provider": "qa.invalid",
                            "model": "fixture-model",
                            "host": "qa.invalid",
                            "path": controlled_path,
                            "status_code": 200,
                            "duration_ms": 5,
                            "input_tokens": 0,
                            "output_tokens": 0,
                            "total_tokens": 0,
                            "streaming": False,
                            "verdict": expected_verdict,
                            "detection": expected_application["reason_code"],
                            "matched_rules": receipt["expected_matched_rule_ids"],
                            "policy_version": identity["policy_version"],
                            "bundle_version": identity["bundle_version"],
                            "rule_outcomes": receipt["expected_rule_outcomes"],
                            "evidence_proof": signed_item["evidence_proof"],
                        }
                        if expected_application["disposition"] in {"monitor", "block"}:
                            usage_request.update(
                                {
                                    "application_policy_version": expected_application[
                                        "application_policy_version"
                                    ],
                                    "application_id": expected_application["service_id"],
                                    "application_intent": expected_application["intent"],
                                    "application_disposition": expected_application[
                                        "disposition"
                                    ],
                                    "application_reason": expected_application[
                                        "reason_code"
                                    ],
                                }
                            )
                        usage_uploads.append(
                            {
                                "capture_id": self.stable_uuid(
                                    f"usage-upload-{receipt['usage_request_id']}"
                                ),
                                "profile_index": profile_index,
                                "request_path": "/api/client/usage",
                                "method": "POST",
                                "request_body": usage_request,
                                "response_status": 200,
                                "response_body": {
                                    "ok": True,
                                    "request_id": receipt["usage_request_id"],
                                    "audit_persisted": True,
                                },
                            }
                        )
                        upstream_hits.append(
                            {
                                "hit_id": self.stable_uuid(
                                    f"upstream-hit-{receipt['usage_request_id']}"
                                ),
                                "profile_index": profile_index,
                                "case_observation_id": receipt["observation_id"],
                                "browser_observation_id": browser_observation_id,
                                "case_token": case_token,
                                "method": "POST",
                                "host": "qa.invalid",
                                "path": controlled_path,
                                "timestamp": (
                                    max(times) + dt.timedelta(milliseconds=20)
                                )
                                .isoformat(timespec="milliseconds")
                                .replace("+00:00", "Z"),
                                "destination_sha256": "pending",
                                "request_input_sha256": receipt["input_sha256"],
                                "response_status": 200,
                            }
                        )

        upstream_destination = {
            "destination_id": "fixture-controlled-upstream-v1",
            "scheme": "https",
            "host": "qa.invalid",
            "port": 443,
            "path_prefix": EVIDENCE.CONTROLLED_PATH_PREFIX,
        }
        upstream_destination_sha256 = EVIDENCE.canonical_json_sha256(
            upstream_destination
        )
        upstream_destination["identity_sha256"] = upstream_destination_sha256
        for hit in upstream_hits:
            hit["destination_sha256"] = upstream_destination_sha256
        upstream_candidates = [
            {
                "profile_index": result["profile_index"],
                "case_observation_id": result["case_observation_id"],
                "browser_observation_id": result["observation_id"],
                "case_token": result["case_token"],
                "expected_hits": 1 if result["observed_action"] == "allow" else 0,
            }
            for result in browser_results
        ]

        source_commit = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=EVIDENCE.REPO_ROOT,
            check=True,
            stdout=subprocess.PIPE,
            text=True,
        ).stdout.strip()
        jwks_capture_id = self.stable_uuid("fixture-jwks-capture")
        signed_bundles = {
            "schema_version": 1,
            "capture_type": "macos_sensor_signed_bundles_v1",
            "source_commit": source_commit,
            "app_id": app_id,
            "jwks_captures": [
                {
                    "capture_id": jwks_capture_id,
                    "request_path": "/api/org/jwks",
                    "method": "GET",
                    "response_status": 200,
                    "response_body": signed["jwks"],
                }
            ],
            "bundle_captures": [
                {
                    "capture_id": self.stable_uuid(
                        f"signed-bundle-p{item['profile_index']}-{item['phase']}"
                    ),
                    "profile_index": item["profile_index"],
                    "phase": item["phase"],
                    "jwks_capture_id": jwks_capture_id,
                    "request_path": "/v1/sensor/bundle",
                    "method": "GET",
                    "query": {"app_id": app_id},
                    "response_status": 200,
                    "response_body": item["envelope"],
                }
                for item in signed["items"]
            ],
        }

        values = {
            "run.json": {
                "schema_version": 1,
                "capture_type": "macos_production_extension_run_v1",
                "extension_version": extension_version,
                "tenant_id": tenant_id,
                "profiles": run_profiles,
            },
            "sensor-uploads.json": {
                "schema_version": 1,
                "capture_type": "macos_sensor_uploads_v1",
                "uploads": uploads,
            },
            "usage-uploads.json": {
                "schema_version": 1,
                "capture_type": "macos_extension_usage_uploads_v1",
                "uploads": usage_uploads,
            },
            "signed-bundles.json": signed_bundles,
            "browser-results.json": {
                "schema_version": 1,
                "capture_type": "macos_extension_browser_results_v1",
                "results": browser_results,
            },
            "upstream-hits.json": {
                "schema_version": 1,
                "capture_type": "macos_extension_upstream_hits_v1",
                "query_id": self.stable_uuid("fixture-complete-upstream-query"),
                "query_complete": True,
                "window_start": "2026-07-19T23:59:00Z",
                "window_end": "2026-07-20T01:00:00Z",
                "destination": upstream_destination,
                "candidates": upstream_candidates,
                "hits": upstream_hits,
            },
            "audit-pages.json": {
                "schema_version": 1,
                "capture_type": "macos_sensor_audit_pages_v1",
                "pages": audit_pages,
            },
            "activity-pages.json": {
                "schema_version": 1,
                "capture_type": "macos_extension_activity_pages_v1",
                "pages": [activity_page],
            },
        }
        self.__class__._fixture_cache = copy.deepcopy(values)
        return values

    def write_fixture(self, root: Path, values: dict[str, dict]) -> Path:
        capture_dir = root / "capture"
        capture_dir.mkdir(mode=0o700)
        for name, value in values.items():
            path = capture_dir / name
            path.write_text(json.dumps(value, separators=(",", ":")), encoding="utf-8")
            path.chmod(0o600)
        return capture_dir

    def generate(self, values: dict[str, dict] | None = None):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        root.chmod(0o700)
        fixture = values or self.fixture()
        capture_dir = self.write_fixture(root, fixture)
        destination = fixture["upstream-hits.json"]["destination"]["identity_sha256"]
        return EVIDENCE.generate(capture_dir, destination), root, capture_dir

    def test_complete_capture_generates_sanitized_fragment_and_private_mapping(self):
        values = self.fixture()
        raw_tenant = values["run.json"]["tenant_id"]
        raw_profile = values["run.json"]["profiles"][0]["profile_identity"]
        raw_device = values["run.json"]["profiles"][0]["device_id"]
        raw_sensor_id = values["run.json"]["profiles"][0]["receipts"][0][
            "sensor_event_ids"
        ][0]
        (fragment, mapping, receipt), root, capture_dir = self.generate(values)

        self.assertEqual(fragment["extension_profile_count"], 2)
        self.assertEqual(fragment["extension_policy_case_count"], 242)
        self.assertEqual(fragment["extension_phase_case_count"], 18)
        self.assertEqual(fragment["extension_usage_event_count"], 170)
        self.assertEqual(fragment["extension_sensor_event_count"], 384)
        self.assertEqual(fragment["extension_browser_result_count"], 260)
        self.assertEqual(fragment["extension_upstream_hit_count"], 170)
        self.assertTrue(fragment["extension_independent_execution_verified"])
        self.assertEqual(len(fragment["extension_profiles"]), 2)
        self.assertEqual(
            fragment["extension_receipt_corpus_sha256"],
            EVIDENCE.canonical_json_sha256(fragment["extension_profiles"]),
        )
        self.assertEqual(
            fragment["extension_profiles"][0]["receipts"][0]["sensor_event_ids"],
            ["ext-p1-s001"],
        )
        serialized_fragment = json.dumps(fragment, sort_keys=True)
        self.assertNotIn(raw_tenant, serialized_fragment)
        self.assertNotIn(raw_profile, serialized_fragment)
        self.assertNotIn(raw_device, serialized_fragment)
        self.assertNotIn(raw_sensor_id, serialized_fragment)
        self.assertNotIn("evidence_proof", serialized_fragment)
        serialized_mapping = json.dumps(mapping, sort_keys=True)
        self.assertIn(raw_sensor_id, serialized_mapping)
        self.assertIn(
            values["sensor-uploads.json"]["uploads"][0]["capture_id"],
            serialized_mapping,
        )
        self.assertNotIn(raw_tenant, serialized_mapping)
        self.assertNotIn(raw_device, serialized_mapping)
        self.assertTrue(receipt["independent_execution_verified"])
        self.assertEqual(receipt["signed_bundle_identity_count"], 10)
        self.assertEqual(receipt["usage_upload_count"], 170)
        self.assertEqual(receipt["browser_result_count"], 260)
        self.assertEqual(receipt["upstream_hit_count"], 170)
        self.assertNotIn(raw_tenant, json.dumps(receipt, sort_keys=True))
        self.assertNotIn(values["signed-bundles.json"]["app_id"], json.dumps(receipt))

        output = root / "fragment.json"
        private_map = root / "mapping.json"
        import_receipt = root / "extension-import.json"
        self.assertEqual(
            EVIDENCE.main(
                [
                    "--capture-dir",
                    str(capture_dir),
                    "--output",
                    str(output),
                    "--private-map",
                    str(private_map),
                    "--import-receipt",
                    str(import_receipt),
                    "--expected-source-commit",
                    values["signed-bundles.json"]["source_commit"],
                    "--expected-upstream-destination-sha256",
                    values["upstream-hits.json"]["destination"]["identity_sha256"],
                ]
            ),
            0,
        )
        self.assertEqual(output.stat().st_mode & 0o777, 0o600)
        self.assertEqual(private_map.stat().st_mode & 0o777, 0o600)
        self.assertEqual(import_receipt.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(raw_sensor_id, output.read_text(encoding="utf-8"))
        self.assertIn(raw_sensor_id, private_map.read_text(encoding="utf-8"))

    def test_generated_fragment_matches_release_aggregator_extension_contract(self):
        (fragment, _, _), _, _ = self.generate()
        profiles = fragment["extension_profiles"]
        self.assertEqual(len(profiles), AGGREGATOR.EXPECTED_EXTENSION_PROFILE_COUNT)
        for profile in profiles:
            self.assertEqual(set(profile), AGGREGATOR.EXTENSION_PROFILE_FIELDS)
            self.assertEqual(
                [identity["phase"] for identity in profile["policy_identities"]],
                list(AGGREGATOR.EXPECTED_EXTENSION_POLICY_PHASES),
            )
            for identity in profile["policy_identities"]:
                self.assertEqual(
                    set(identity), AGGREGATOR.EXTENSION_POLICY_IDENTITY_FIELDS
                )
            self.assertEqual(
                len(profile["receipts"]),
                AGGREGATOR.EXPECTED_EXTENSION_CASES_PER_PROFILE,
            )
            self.assertEqual(
                len(profile["phase_receipts"]),
                AGGREGATOR.EXPECTED_EXTENSION_PHASE_CASES_PER_PROFILE,
            )
            for receipt in profile["receipts"] + profile["phase_receipts"]:
                self.assertEqual(
                    set(receipt),
                    (AGGREGATOR.EXTENSION_RECEIPT_FIELDS - {"execution_witness_sha256"})
                    | {
                        "browser_execution_verified",
                        "upstream_verified",
                    },
                )
            all_receipts = profile["receipts"] + profile["phase_receipts"]
            self.assertEqual(
                sum(receipt["usage_verified"] for receipt in all_receipts),
                AGGREGATOR.EXPECTED_EXTENSION_USAGE_PER_PROFILE,
            )
            self.assertEqual(
                sum(len(receipt["sensor_event_ids"]) for receipt in all_receipts),
                AGGREGATOR.EXPECTED_EXTENSION_SENSOR_PER_PROFILE,
            )
        self.assertEqual(
            fragment["extension_receipt_corpus_sha256"],
            AGGREGATOR.canonical_json_sha256(profiles),
        )

    def test_missing_or_incomplete_api_pages_are_rejected(self):
        with self.subTest("missing final durable audit page"):
            values = self.fixture()
            values["audit-pages.json"]["pages"].pop()
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "complete audit page|complete query"):
                self.generate(values)

        with self.subTest("incomplete Activity page"):
            values = self.fixture()
            page = values["activity-pages.json"]["pages"][0]
            page["response"]["events"].pop()
            page["response"]["total"] -= 1
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "complete Activity page"):
                self.generate(values)

    def test_duplicate_replayed_ids_and_atomic_response_mismatch_are_rejected(self):
        with self.subTest("replayed sensor event"):
            values = self.fixture()
            uploads = values["sensor-uploads.json"]["uploads"]
            uploads[1]["request_body"]["events"][0]["id"] = uploads[0]["request_body"][
                "events"
            ][0]["id"]
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "duplicate uploaded sensor"):
                self.generate(values)

        with self.subTest("atomic accepted count"):
            values = self.fixture()
            values["sensor-uploads.json"]["uploads"][0]["response_body"]["accepted"] -= 1
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "not atomically accepted"):
                self.generate(values)

        with self.subTest("cross-kind evidence ID"):
            values = self.fixture()
            profile = values["run.json"]["profiles"][0]
            profile["receipts"][0]["usage_request_id"] = profile["receipts"][0][
                "sensor_event_ids"
            ][0]
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "reuses another raw evidence ID"):
                self.generate(values)

    def test_source_device_policy_bundle_version_and_profile_mismatches_are_rejected(self):
        mutations = (
            (
                "wrong Activity source",
                lambda values: values["activity-pages.json"]["pages"][0]["response"][
                    "events"
                ][0].__setitem__("source", "macos"),
                "source/device/signed identity",
            ),
            (
                "wrong Activity device",
                lambda values: values["activity-pages.json"]["pages"][0]["response"][
                    "events"
                ][0].__setitem__("device_id", "another-device"),
                "source/device/signed identity",
            ),
            (
                "wrong Activity policy",
                lambda values: values["activity-pages.json"]["pages"][0]["response"][
                    "events"
                ][0].__setitem__("policy_version", "another-policy"),
                "source/device/signed identity",
            ),
            (
                "wrong Activity bundle",
                lambda values: values["activity-pages.json"]["pages"][0]["response"][
                    "events"
                ][0].__setitem__("bundle_version", "sb_00000000000000000000000000000000"),
                "source/device/signed identity",
            ),
            (
                "wrong Activity extension version",
                lambda values: values["activity-pages.json"]["pages"][0]["response"][
                    "events"
                ][0].__setitem__("version", "9.9.9"),
                "source/device/signed identity",
            ),
            (
                "sensor upload assigned to other profile",
                lambda values: values["sensor-uploads.json"]["uploads"][0].__setitem__(
                    "profile_index", 2
                ),
                "tenant/device differs",
            ),
        )
        for name, mutate, error in mutations:
            with self.subTest(name):
                values = self.fixture()
                mutate(values)
                with self.assertRaisesRegex(EVIDENCE.EvidenceError, error):
                    self.generate(values)

        with self.subTest("different extension ID across profiles"):
            values = self.fixture()
            profile = values["run.json"]["profiles"][1]
            profile["installation"]["extension_id"] = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            profile["restart"]["extension_id"] = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "one exact extension ID"):
                self.generate(values)

    def test_rule_order_outcomes_application_verdict_and_status_are_case_bound(self):
        def sensor_event(values, event_id):
            for upload in values["sensor-uploads.json"]["uploads"]:
                for event in upload["request_body"]["events"]:
                    if event["id"] == event_id:
                        return event
            self.fail(f"missing sensor event {event_id}")

        def audit_record(values, event_id):
            for page in values["audit-pages.json"]["pages"]:
                for record in page["response"]["records"]:
                    if record["id"] == event_id:
                        return record
            self.fail(f"missing audit record {event_id}")

        def activity_event(values, request_id):
            for page in values["activity-pages.json"]["pages"]:
                for event in page["response"]["events"]:
                    if event["request_id"] == request_id:
                        return event
            self.fail(f"missing Activity event {request_id}")

        with self.subTest("sensor matched rules"):
            values = self.fixture()
            receipt = values["run.json"]["profiles"][0]["receipts"][1]
            event_id = receipt["sensor_event_ids"][-1]
            event = sensor_event(values, event_id)
            event["rule_ids"] = ["R-WRONG-001"]
            audit_record(values, event_id)["detection_rules_matched"] = ["R-WRONG-001"]
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "sensor rule/application"):
                self.generate(values)

        with self.subTest("ordered sensor outcomes"):
            values = self.fixture()
            receipt = values["run.json"]["profiles"][0]["phase_receipts"][6]
            event_id = receipt["sensor_event_ids"][-1]
            event = sensor_event(values, event_id)
            event["rule_outcomes"] = list(reversed(event["rule_outcomes"]))
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "sensor rule/application"):
                self.generate(values)

        with self.subTest("Activity rule order"):
            values = self.fixture()
            receipt = values["run.json"]["profiles"][0]["phase_receipts"][6]
            activity = activity_event(values, receipt["usage_request_id"])
            activity["matched_rules"] = list(reversed(activity["matched_rules"]))
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "Activity rule/application"):
                self.generate(values)

        with self.subTest("application identity"):
            values = self.fixture()
            receipt = values["run.json"]["profiles"][0]["receipts"][1]
            event = sensor_event(values, receipt["sensor_event_ids"][-1])
            event["application_id"] = "different-service"
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "sensor rule/application"):
                self.generate(values)

        with self.subTest("Activity verdict"):
            values = self.fixture()
            receipt = values["run.json"]["profiles"][0]["receipts"][1]
            activity_event(values, receipt["usage_request_id"])["verdict"] = "allow"
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "allowed Activity verdict"):
                self.generate(values)

        with self.subTest("Activity status"):
            values = self.fixture()
            receipt = values["run.json"]["profiles"][0]["receipts"][37]
            activity_event(values, receipt["sensor_event_ids"][-1])["status_code"] = 200
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "block Activity result"):
                self.generate(values)

    def test_claimed_rule_cannot_diverge_from_actual_outcomes_or_disappear(self):
        with self.subTest("claimed rule differs from exact sensor and Activity outcome"):
            values = self.fixture()
            receipt = values["run.json"]["profiles"][0]["receipts"][37]
            receipt["rule_id"] = "R-CLAIMED-DIFFERENT"
            with self.assertRaisesRegex(
                EVIDENCE.EvidenceError, "claimed positive rule has no exact rule outcome"
            ):
                self.generate(values)

        with self.subTest("two-sensor managed claim has no actual rule outcome"):
            values = self.fixture()
            receipt = values["run.json"]["profiles"][0]["receipts"][1]
            self.assertEqual(len(receipt["sensor_event_ids"]), 2)
            receipt["expected_rule_outcomes"] = []
            receipt["expected_matched_rule_ids"] = ["application-policy"]
            with self.assertRaisesRegex(
                EVIDENCE.EvidenceError, "claimed positive rule has no exact rule outcome"
            ):
                self.generate(values)

    def test_activity_filter_and_capture_window_are_bound(self):
        with self.subTest("response source filter"):
            values = self.fixture()
            values["activity-pages.json"]["pages"][0]["response"]["filters"][
                "sources"
            ] = ["macos"]
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "filters.*extension source"):
                self.generate(values)

        with self.subTest("relevant Activity outside audit window"):
            values = self.fixture()
            values["activity-pages.json"]["pages"][0]["response"]["events"][0][
                "timestamp"
            ] = "2026-07-21T00:00:00Z"
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "outside.*audit capture window"):
                self.generate(values)

        with self.subTest("audit pages change window"):
            values = self.fixture()
            values["audit-pages.json"]["pages"][1]["query"]["to"] = "2026-07-20T02:00:00Z"
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "changed query snapshot"):
                self.generate(values)

        with self.subTest("audit response record outside query window"):
            values = self.fixture()
            values["audit-pages.json"]["pages"][0]["response"]["records"][0][
                "ts"
            ] = "2026-07-21T00:00:00Z"
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "outside.*audit query window"):
                self.generate(values)

        with self.subTest("durable audit response semantics"):
            values = self.fixture()
            values["audit-pages.json"]["pages"][0]["response"]["records"][0][
                "auth_method"
            ] = "session"
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "durable audit record differs"):
                self.generate(values)

        with self.subTest("Activity pagination semantics change"):
            values = self.fixture()
            original = values["activity-pages.json"]["pages"][0]
            events = original["response"]["events"]
            pages = []
            for offset in range(0, len(events), 100):
                chunk = events[offset : offset + 100]
                page = copy.deepcopy(original)
                page["query"]["offset"] = offset
                page["query"]["limit"] = 100
                page["response"]["events"] = chunk
                page["response"]["total"] = len(chunk)
                pages.append(page)
            pages[1]["response"]["all_total"] += 1
            values["activity-pages.json"]["pages"] = pages
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "response semantics changed"):
                self.generate(values)

    def test_required_signed_policy_event_cannot_be_removed_or_replaced_by_discovery(self):
        with self.subTest("remove signed policy event"):
            values = self.fixture()
            receipt = values["run.json"]["profiles"][0]["receipts"][1]
            removed_id = receipt["sensor_event_ids"].pop()
            for upload in values["sensor-uploads.json"]["uploads"]:
                original_count = len(upload["request_body"]["events"])
                upload["request_body"]["events"] = [
                    event
                    for event in upload["request_body"]["events"]
                    if event["id"] != removed_id
                ]
                if len(upload["request_body"]["events"]) != original_count:
                    upload["response_body"]["accepted"] -= 1
            audit_pages = values["audit-pages.json"]["pages"]
            records = [
                record
                for page in audit_pages
                for record in page["response"]["records"]
                if record["id"] != removed_id
            ]
            template = audit_pages[0]
            rebuilt_pages = []
            for page_number, start in enumerate(range(0, len(records), 100), start=1):
                page = copy.deepcopy(template)
                page["query"]["page"] = page_number
                page["response"]["records"] = records[start : start + 100]
                page["response"]["total"] = len(records)
                page["response"]["page"] = page_number
                rebuilt_pages.append(page)
            values["audit-pages.json"]["pages"] = rebuilt_pages
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "no exact signed policy event"):
                self.generate(values)

        with self.subTest("replace required policy observation with discovery-only evidence"):
            values = self.fixture()
            receipt = values["run.json"]["profiles"][0]["phase_receipts"][0]
            event_id = receipt["sensor_event_ids"][0]
            event = next(
                event
                for upload in values["sensor-uploads.json"]["uploads"]
                for event in upload["request_body"]["events"]
                if event["id"] == event_id
            )
            event["type"] = "discovery"
            event["verdict"] = "allow"
            event["rule_ids"] = []
            for field in (
                "policy_version",
                "bundle_version",
                "evidence_proof",
                "rule_outcomes",
                "application_policy_version",
                "application_id",
                "application_intent",
                "application_disposition",
                "application_reason",
            ):
                event.pop(field, None)
            record = next(
                record
                for page in values["audit-pages.json"]["pages"]
                for record in page["response"]["records"]
                if record["id"] == event_id
            )
            record["policy_version"] = "sensor-v1"
            record["catalog_version"] = "sensor-v1"
            record["detection_rules_matched"] = []
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "no exact signed policy event"):
                self.generate(values)

    def test_raw_content_and_credential_bearing_capture_shapes_are_rejected(self):
        with self.subTest("protected Activity content"):
            values = self.fixture()
            values["activity-pages.json"]["pages"][0]["response"]["events"][0][
                "user_prompt"
            ] = "do not export this prompt"
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "protected content"):
                self.generate(values)

        with self.subTest("credential-bearing upload wrapper"):
            values = self.fixture()
            values["sensor-uploads.json"]["uploads"][0]["authorization"] = "Bearer secret"
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "unknown|fields differ"):
                self.generate(values)

        with self.subTest("unknown event field"):
            values = self.fixture()
            values["sensor-uploads.json"]["uploads"][0]["request_body"]["events"][0][
                "access_token"
            ] = "secret"
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "unknown fields"):
                self.generate(values)

    def test_capture_permissions_symlinks_and_size_are_fail_closed(self):
        with self.subTest("world-readable file"):
            values = self.fixture()
            (_, _, _), _, capture_dir = self.generate(values)
            (capture_dir / "run.json").chmod(0o644)
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "group/world accessible"):
                EVIDENCE.generate(
                    capture_dir,
                    values["upstream-hits.json"]["destination"]["identity_sha256"],
                )

        with self.subTest("symlink file"):
            values = self.fixture()
            temporary = tempfile.TemporaryDirectory()
            self.addCleanup(temporary.cleanup)
            root = Path(temporary.name).resolve()
            root.chmod(0o700)
            capture_dir = self.write_fixture(root, values)
            outside = root / "outside.json"
            outside.write_text(json.dumps(values["run.json"]), encoding="utf-8")
            outside.chmod(0o600)
            (capture_dir / "run.json").unlink()
            (capture_dir / "run.json").symlink_to(outside)
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "regular non-symlink"):
                EVIDENCE.generate(
                    capture_dir,
                    values["upstream-hits.json"]["destination"]["identity_sha256"],
                )

        with self.subTest("oversized file"):
            values = self.fixture()
            (_, _, _), _, capture_dir = self.generate(values)
            path = capture_dir / "run.json"
            path.write_bytes(b"x" * (EVIDENCE.MAX_CAPTURE_BYTES + 1))
            path.chmod(0o600)
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "invalid size"):
                EVIDENCE.generate(
                    capture_dir,
                    values["upstream-hits.json"]["destination"]["identity_sha256"],
                )

        with self.subTest("world-searchable directory"):
            values = self.fixture()
            (_, _, _), _, capture_dir = self.generate(values)
            capture_dir.chmod(0o755)
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "0700"):
                EVIDENCE.generate(
                    capture_dir,
                    values["upstream-hits.json"]["destination"]["identity_sha256"],
                )

        with self.subTest("CLI capture directory symlink"):
            values = self.fixture()
            temporary = tempfile.TemporaryDirectory()
            self.addCleanup(temporary.cleanup)
            root = Path(temporary.name).resolve()
            root.chmod(0o700)
            capture_dir = self.write_fixture(root, values)
            capture_link = root / "capture-link"
            capture_link.symlink_to(capture_dir, target_is_directory=True)
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "capture directory"):
                EVIDENCE.main(
                    [
                        "--capture-dir",
                        str(capture_link),
                        "--output",
                        str(root / "fragment.json"),
                        "--private-map",
                        str(root / "mapping.json"),
                        "--import-receipt",
                        str(root / "receipt.json"),
                        "--expected-source-commit",
                        values["signed-bundles.json"]["source_commit"],
                        "--expected-upstream-destination-sha256",
                        values["upstream-hits.json"]["destination"]["identity_sha256"],
                    ]
                )

    def test_second_output_failure_cleans_only_the_created_private_mapping(self):
        values = self.fixture()
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        root.chmod(0o700)
        capture_dir = self.write_fixture(root, values)
        output = root / "fragment.json"
        private_map = root / "mapping.json"
        import_receipt = root / "receipt.json"
        real_write = EVIDENCE.write_exclusive_at
        calls = 0

        def fail_second(directory_fd, filename, value):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise EVIDENCE.EvidenceError("injected second output failure")
            return real_write(directory_fd, filename, value)

        with mock.patch.object(EVIDENCE, "write_exclusive_at", side_effect=fail_second):
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "injected second"):
                EVIDENCE.main(
                    [
                        "--capture-dir",
                        str(capture_dir),
                        "--output",
                        str(output),
                        "--private-map",
                        str(private_map),
                        "--import-receipt",
                        str(import_receipt),
                        "--expected-source-commit",
                        values["signed-bundles.json"]["source_commit"],
                        "--expected-upstream-destination-sha256",
                        values["upstream-hits.json"]["destination"]["identity_sha256"],
                    ]
                )
        self.assertFalse(private_map.exists())
        self.assertFalse(output.exists())
        self.assertFalse(import_receipt.exists())

    def test_output_parents_are_inode_bound_owned_and_outside_capture(self):
        with self.subTest("nested ancestor symlink"):
            values = self.fixture()
            temporary = tempfile.TemporaryDirectory()
            self.addCleanup(temporary.cleanup)
            root = Path(temporary.name).resolve()
            root.chmod(0o700)
            capture_dir = self.write_fixture(root, values)
            real_parent = root / "real-review"
            real_parent.mkdir(mode=0o700)
            linked_parent = root / "linked-review"
            linked_parent.symlink_to(real_parent, target_is_directory=True)
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "safely traverse"):
                EVIDENCE.main(
                    [
                        "--capture-dir",
                        str(capture_dir),
                        "--output",
                        str(linked_parent / "fragment.json"),
                        "--private-map",
                        str(root / "mapping.json"),
                        "--import-receipt",
                        str(root / "receipt.json"),
                        "--expected-source-commit",
                        values["signed-bundles.json"]["source_commit"],
                        "--expected-upstream-destination-sha256",
                        values["upstream-hits.json"]["destination"]["identity_sha256"],
                    ]
                )

        with self.subTest("actual output parent is capture directory"):
            values = self.fixture()
            temporary = tempfile.TemporaryDirectory()
            self.addCleanup(temporary.cleanup)
            root = Path(temporary.name).resolve()
            root.chmod(0o700)
            capture_dir = self.write_fixture(root, values)
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "outside.*capture"):
                EVIDENCE.main(
                    [
                        "--capture-dir",
                        str(capture_dir),
                        "--output",
                        str(capture_dir / "fragment.json"),
                        "--private-map",
                        str(root / "mapping.json"),
                        "--import-receipt",
                        str(root / "receipt.json"),
                        "--expected-source-commit",
                        values["signed-bundles.json"]["source_commit"],
                        "--expected-upstream-destination-sha256",
                        values["upstream-hits.json"]["destination"]["identity_sha256"],
                    ]
                )
            self.assertFalse((capture_dir / "fragment.json").exists())
            self.assertFalse((root / "mapping.json").exists())

        with self.subTest("wrong output parent owner"):
            temporary = tempfile.TemporaryDirectory()
            self.addCleanup(temporary.cleanup)
            root = Path(temporary.name).resolve()
            root.chmod(0o700)
            with mock.patch.object(EVIDENCE.os, "geteuid", return_value=os.geteuid() + 1):
                with self.assertRaisesRegex(EVIDENCE.EvidenceError, "owned by.*operator"):
                    EVIDENCE.open_secure_output_parent(root / "fragment.json", "test output")

        with self.subTest("parent path replacement cannot redirect create"):
            temporary = tempfile.TemporaryDirectory()
            self.addCleanup(temporary.cleanup)
            root = Path(temporary.name).resolve()
            root.chmod(0o700)
            original_parent = root / "review"
            original_parent.mkdir(mode=0o700)
            output = original_parent / "fragment.json"
            parent_fd, _, _ = EVIDENCE.open_secure_output_parent(output, "test output")
            try:
                bound_parent = root / "review-bound"
                original_parent.rename(bound_parent)
                original_parent.mkdir(mode=0o700)
                EVIDENCE.write_exclusive_at(
                    parent_fd, output.name, {"schema_version": 1}
                )
            finally:
                os.close(parent_fd)
            self.assertTrue((bound_parent / "fragment.json").is_file())
            self.assertFalse((original_parent / "fragment.json").exists())

    def test_partial_exclusive_output_is_removed_on_write_failure(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        root.chmod(0o700)
        output = root / "partial.json"
        parent_fd, _, _ = EVIDENCE.open_secure_output_parent(output, "test output")
        try:
            with mock.patch.object(
                EVIDENCE.os, "fsync", side_effect=OSError("injected fsync")
            ):
                with self.assertRaisesRegex(OSError, "injected fsync"):
                    EVIDENCE.write_exclusive_at(
                        parent_fd, output.name, {"schema_version": 1}
                    )
        finally:
            os.close(parent_fd)
        self.assertFalse(output.exists())

    def test_duplicate_json_fields_are_rejected_before_correlation(self):
        values = self.fixture()
        (_, _, _), _, capture_dir = self.generate(values)
        path = capture_dir / "run.json"
        path.write_text(
            '{"schema_version":1,"schema_version":1,"capture_type":"x"}',
            encoding="utf-8",
        )
        path.chmod(0o600)
        with self.assertRaisesRegex(EVIDENCE.EvidenceError, "duplicate JSON field"):
            EVIDENCE.generate(
                capture_dir,
                values["upstream-hits.json"]["destination"]["identity_sha256"],
            )

    def test_numeric_type_confusion_is_rejected(self):
        with self.subTest("boolean schema version"):
            values = self.fixture()
            values["run.json"]["schema_version"] = True
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "schema version"):
                self.generate(values)

        with self.subTest("boolean accepted count"):
            values = self.fixture()
            upload = values["sensor-uploads.json"]["uploads"][1]
            upload["request_body"]["events"] = upload["request_body"]["events"][:1]
            upload["response_body"]["accepted"] = True
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "accepted count"):
                self.generate(values)

    def test_signed_bundle_matrix_app_identity_and_proofs_fail_closed(self):
        with self.subTest("missing phase bundle"):
            values = self.fixture()
            values["signed-bundles.json"]["bundle_captures"].pop()
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "exactly ten"):
                self.generate(values)

        with self.subTest("swapped phase bundles"):
            values = self.fixture()
            bundles = values["signed-bundles.json"]["bundle_captures"]
            bundles[0], bundles[1] = bundles[1], bundles[0]
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "incomplete or unordered"):
                self.generate(values)

        with self.subTest("duplicate phase bundle"):
            values = self.fixture()
            bundles = values["signed-bundles.json"]["bundle_captures"]
            bundles[1] = copy.deepcopy(bundles[0])
            with self.assertRaisesRegex(
                EVIDENCE.EvidenceError, "capture ID|incomplete or unordered"
            ):
                self.generate(values)

        with self.subTest("wrong private App ID"):
            values = self.fixture()
            values["signed-bundles.json"]["app_id"] = "another-production-app"
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "App ID|bundle GET"):
                self.generate(values)

        with self.subTest("forged envelope signature"):
            values = self.fixture()
            envelope = values["signed-bundles.json"]["bundle_captures"][0][
                "response_body"
            ]
            envelope["signature"] = (
                ("A" if envelope["signature"][0] != "A" else "B")
                + envelope["signature"][1:]
            )
            with self.assertRaisesRegex(
                EVIDENCE.EvidenceError, "signed sensor bundle verification failed"
            ):
                self.generate(values)

        with self.subTest("unknown envelope key ID"):
            values = self.fixture()
            values["signed-bundles.json"]["bundle_captures"][0]["response_body"][
                "key_id"
            ] = "unknown-production-key"
            with self.assertRaisesRegex(
                EVIDENCE.EvidenceError, "signed sensor bundle verification failed"
            ):
                self.generate(values)

        with self.subTest("usage proof from another device/phase"):
            values = self.fixture()
            uploads = values["usage-uploads.json"]["uploads"]
            uploads[0]["request_body"]["evidence_proof"] = copy.deepcopy(
                uploads[-1]["request_body"]["evidence_proof"]
            )
            with self.assertRaisesRegex(
                EVIDENCE.EvidenceError, "proof differs|signed rule evidence differs"
            ):
                self.generate(values)

    def test_usage_and_browser_witnesses_are_exact_not_activity_substitutes(self):
        with self.subTest("missing usage upload"):
            values = self.fixture()
            values["usage-uploads.json"]["uploads"].pop()
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "exactly 170"):
                self.generate(values)

        with self.subTest("duplicate usage upload"):
            values = self.fixture()
            uploads = values["usage-uploads.json"]["uploads"]
            uploads[-1] = copy.deepcopy(uploads[0])
            with self.assertRaisesRegex(
                EVIDENCE.EvidenceError, "duplicate.*(capture ID|usage request)"
            ):
                self.generate(values)

        with self.subTest("usage upload assigned to wrong profile"):
            values = self.fixture()
            values["usage-uploads.json"]["uploads"][0]["profile_index"] = 2
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "exact profile"):
                self.generate(values)

        with self.subTest("response request ID mismatch"):
            values = self.fixture()
            values["usage-uploads.json"]["uploads"][0]["response_body"][
                "request_id"
            ] = self.stable_uuid("wrong-usage-response")
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "durably audited"):
                self.generate(values)

        with self.subTest("response did not persist audit"):
            values = self.fixture()
            values["usage-uploads.json"]["uploads"][0]["response_body"][
                "audit_persisted"
            ] = False
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "durably audited"):
                self.generate(values)

        with self.subTest("compatible Activity cannot replace exact usage request"):
            values = self.fixture()
            values["usage-uploads.json"]["uploads"][0]["request_body"][
                "app_id"
            ] = "synthetic-other-app"
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "enrollment/source/version"):
                self.generate(values)

        with self.subTest("missing Chrome result"):
            values = self.fixture()
            values["browser-results.json"]["results"].pop()
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "exactly 260"):
                self.generate(values)

        with self.subTest("Chrome outcome not independently observed"):
            values = self.fixture()
            values["browser-results.json"]["results"][0][
                "chrome_outcome_observed"
            ] = False
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "independent Chrome outcome"):
                self.generate(values)

    def test_complete_upstream_query_proves_170_one_hit_and_90_zero_hit_cases(self):
        with self.subTest("query completeness flag false"):
            values = self.fixture()
            values["upstream-hits.json"]["query_complete"] = False
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "query is not complete"):
                self.generate(values)

        with self.subTest("truncated candidate set"):
            values = self.fixture()
            values["upstream-hits.json"]["candidates"].pop()
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "exactly 260 candidates"):
                self.generate(values)

        with self.subTest("browser execution outside query window"):
            values = self.fixture()
            values["upstream-hits.json"]["window_start"] = "2026-07-20T00:02:00Z"
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "Chrome execution falls outside"):
                self.generate(values)

        with self.subTest("externally unapproved destination"):
            values = self.fixture()
            approved = values["upstream-hits.json"]["destination"]["identity_sha256"]
            destination = values["upstream-hits.json"]["destination"]
            destination["destination_id"] = "foreign-upstream-v1"
            destination["identity_sha256"] = EVIDENCE.canonical_json_sha256(
                {
                    key: destination[key]
                    for key in (
                        "destination_id",
                        "scheme",
                        "host",
                        "port",
                        "path_prefix",
                    )
                }
            )
            temporary = tempfile.TemporaryDirectory()
            self.addCleanup(temporary.cleanup)
            root = Path(temporary.name).resolve()
            root.chmod(0o700)
            capture = self.write_fixture(root, values)
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "externally approved"):
                EVIDENCE.generate(capture, approved)

        with self.subTest("blocked case reached upstream"):
            values = self.fixture()
            blocked = next(
                result
                for result in values["browser-results.json"]["results"]
                if result["observed_action"] == "block"
            )
            replacement = copy.deepcopy(values["upstream-hits.json"]["hits"][0])
            replacement.update(
                {
                    "hit_id": self.stable_uuid("forbidden-blocked-upstream-hit"),
                    "profile_index": blocked["profile_index"],
                    "case_observation_id": blocked["case_observation_id"],
                    "browser_observation_id": blocked["observation_id"],
                    "case_token": blocked["case_token"],
                    "host": blocked["controlled_host"],
                    "path": blocked["controlled_path"],
                    "timestamp": blocked["completed_at"],
                    "request_input_sha256": blocked["input_sha256"],
                }
            )
            values["upstream-hits.json"]["hits"][0] = replacement
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "extension-blocked case"):
                self.generate(values)

        with self.subTest("duplicate allow hit"):
            values = self.fixture()
            values["upstream-hits.json"]["hits"][-1] = copy.deepcopy(
                values["upstream-hits.json"]["hits"][0]
            )
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "duplicate.*hit"):
                self.generate(values)

    def test_near_miss_targets_require_exact_signed_state_and_version(self):
        receipt = next(
            receipt
            for receipt in self.fixture()["run.json"]["profiles"][0]["receipts"]
            if receipt["taxonomy"] == "managed_near_miss"
        )
        expected = {receipt["rule_id"]: ("managed", "1")}
        valid_control = {
            "kind": "managed",
            "version": "1",
            "status": "active",
            "configured_action": "monitor",
            "effective_action": "monitor",
            "priority": 100,
        }
        with self.subTest("absent near-miss target"):
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "lacks its exact signed"):
                EVIDENCE.validate_signed_rule_controls(receipt, {}, expected, "near miss")
        with self.subTest("wrong near-miss target version"):
            wrong = copy.deepcopy(valid_control)
            wrong["version"] = "2"
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "state/version"):
                EVIDENCE.validate_signed_rule_controls(
                    receipt, {receipt["rule_id"]: wrong}, expected, "near miss"
                )

    def test_raw_digest_receipt_is_stable_and_binds_exact_capture_bytes(self):
        values = self.fixture()
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        root.chmod(0o700)
        capture = self.write_fixture(root, values)
        destination = values["upstream-hits.json"]["destination"]["identity_sha256"]
        fragment_one, mapping_one, receipt_one = EVIDENCE.generate(capture, destination)
        run_path = capture / "run.json"
        exact_compact_sha = hashlib.sha256(run_path.read_bytes()).hexdigest()
        self.assertEqual(receipt_one["raw_capture_sha256"]["run.json"], exact_compact_sha)
        self.assertEqual(
            receipt_one["raw_capture_corpus_sha256"],
            EVIDENCE.canonical_json_sha256(receipt_one["raw_capture_sha256"]),
        )
        run_path.write_text(json.dumps(values["run.json"], indent=2), encoding="utf-8")
        run_path.chmod(0o600)
        fragment_two, mapping_two, receipt_two = EVIDENCE.generate(capture, destination)
        self.assertEqual(fragment_one, fragment_two)
        self.assertEqual(mapping_one, mapping_two)
        self.assertEqual(
            receipt_one["sanitized_fragment_sha256"],
            receipt_two["sanitized_fragment_sha256"],
        )
        self.assertNotEqual(
            receipt_one["raw_capture_sha256"]["run.json"],
            receipt_two["raw_capture_sha256"]["run.json"],
        )
        self.assertNotEqual(
            receipt_one["raw_capture_corpus_sha256"],
            receipt_two["raw_capture_corpus_sha256"],
        )

    def test_checkout_and_descriptor_bound_tool_reads_reject_mutation(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        root.chmod(0o700)
        for relative in EVIDENCE.PROTECTED_TOOL_PATHS:
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"fixture source for {relative}\n", encoding="utf-8")
        subprocess.run(["git", "init", "-q"], cwd=root, check=True)
        subprocess.run(["git", "add", *EVIDENCE.PROTECTED_TOOL_PATHS], cwd=root, check=True)
        subprocess.run(
            [
                "git",
                "-c",
                "user.name=Evidence Test",
                "-c",
                "user.email=evidence@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-qm",
                "fixture",
            ],
            cwd=root,
            check=True,
        )
        commit = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=root,
            check=True,
            text=True,
            stdout=subprocess.PIPE,
        ).stdout.strip()
        identity = REAL_VALIDATE_CLEAN_CHECKOUT(commit, root)
        self.assertEqual(set(identity), {
            "importer_sha256",
            "verifier_source_sha256",
            "go_mod_sha256",
            "go_sum_sha256",
            "verifier_dependencies_sha256",
            "protected_source_bindings_sha256",
        })

        dirty = root / EVIDENCE.PROTECTED_TOOL_PATHS[1]
        dirty.write_text("dirty verifier source\n", encoding="utf-8")
        with self.assertRaisesRegex(EVIDENCE.EvidenceError, "dirty or untracked"):
            REAL_VALIDATE_CLEAN_CHECKOUT(commit, root)

        source = root / "descriptor-source.bin"
        source.write_bytes(b"a" * (2 * 1024 * 1024))
        source.chmod(0o600)
        real_read = EVIDENCE.os.read
        mutated = False

        def mutate_during_read(descriptor, size):
            nonlocal mutated
            chunk = real_read(descriptor, size)
            if not mutated:
                mutated = True
                with source.open("r+b") as stream:
                    stream.seek(-1, os.SEEK_END)
                    stream.write(b"b")
                    stream.flush()
                    os.fsync(stream.fileno())
            return chunk

        with mock.patch.object(EVIDENCE.os, "read", side_effect=mutate_during_read):
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "changed while it was read"):
                EVIDENCE.exact_source_file(source, "swapped source")

        target = root / "real-tool"
        target.write_text("tool\n", encoding="utf-8")
        target.chmod(0o500)
        link = root / "linked-tool"
        link.symlink_to(target)
        with self.assertRaisesRegex(EVIDENCE.EvidenceError, "regular non-symlink"):
            EVIDENCE.exact_source_file(link, "linked source")
        target.chmod(0o770)
        with self.assertRaisesRegex(EVIDENCE.EvidenceError, "non-writable executable"):
            EVIDENCE.executable_identity(target, "writable Go executable")

    def test_identity_hashes_preserve_the_exact_observed_utf8(self):
        values = self.fixture()
        decomposed_identity = "Chrome Production QA e\u0301"
        profile = values["run.json"]["profiles"][0]
        profile["profile_identity"] = decomposed_identity
        profile["installation"]["profile_identity"] = decomposed_identity
        profile["restart"]["profile_identity"] = decomposed_identity
        for result in values["browser-results.json"]["results"]:
            if result["profile_index"] == 1:
                result["browser_profile_identity"] = decomposed_identity
        (fragment, _, _), _, _ = self.generate(values)
        self.assertEqual(
            fragment["extension_profiles"][0]["profile_identity_sha256"],
            hashlib.sha256(decomposed_identity.encode("utf-8")).hexdigest(),
        )


if __name__ == "__main__":
    unittest.main()
