#!/usr/bin/env python3
"""Fail-closed authorization for code scheduled on the privileged macOS runner."""

import argparse
import json
import pathlib
import sys


class AuthorityError(ValueError):
    pass


APPROVED_REVIEWER = ("Team", "Bypass-Labs", "release-maintainers")


def require(value: bool, message: str) -> None:
    if not value:
        raise AuthorityError(message)


def validate(evidence: dict) -> None:
    require(evidence.get("schema") == 2, "unsupported authority evidence schema")
    require(evidence.get("source_commit") == evidence.get("main_commit"),
            "workflow event source is not the exact protected main commit")
    require(evidence.get("tag_commit") == evidence.get("main_commit"),
            "release tag is not the exact protected main commit")

    branch = evidence.get("main_protection", {})
    require(branch.get("required_pull_request_reviews") is not None,
            "main does not require pull-request reviews")
    require(bool(branch.get("required_status_checks", {}).get("contexts")),
            "main does not require status checks")
    require(branch.get("enforce_admins", {}).get("enabled") is True,
            "main protection does not include administrators")

    tag = evidence.get("tag_ruleset", {})
    require(tag.get("enforcement") == "active", "release-tag ruleset is not active")
    require(tag.get("target") == "tag", "release-tag ruleset does not target tags")
    include = tag.get("conditions", {}).get("ref_name", {}).get("include", [])
    require("refs/tags/v*" in include, "release-tag ruleset does not cover v* tags")
    rule_types = {rule.get("type") for rule in tag.get("rules", [])}
    require("creation" in rule_types and "update" in rule_types and "deletion" in rule_types,
            "release-tag ruleset does not restrict create, update, and delete")

    environment = evidence.get("environment", {})
    require(environment.get("name") == "macos-production-qualification",
            "wrong protected environment")
    reviewer_rules = [
        rule for rule in environment.get("protection_rules", [])
        if rule.get("type") == "required_reviewers"
    ]
    require(len(reviewer_rules) == 1,
            "macOS environment must have exactly one required-reviewers rule")
    reviewers = reviewer_rules[0].get("reviewers")
    require(isinstance(reviewers, list) and reviewers,
            "macOS environment required-reviewers rule is empty")
    approved_reviewers = set()
    for entry in reviewers:
        reviewer = entry.get("reviewer") if isinstance(entry, dict) else None
        if not isinstance(reviewer, dict):
            continue
        organization = reviewer.get("organization_url", "").rstrip("/").rsplit("/", 1)[-1]
        approved_reviewers.add((entry.get("type"), organization, reviewer.get("slug")))
    require(approved_reviewers == {APPROVED_REVIEWER},
            "macOS environment reviewers are not the approved release-maintainers team")
    require(environment.get("can_admins_bypass") is False,
            "macOS environment allows administrator bypass")
    policy = environment.get("deployment_branch_policy") or {}
    require(policy.get("protected_branches") is True,
            "macOS environment is not limited to protected branches")

    group_ids = []
    for prefix, expected_name in (("", "webcook-macos-release"), ("qa_", "webcook-macos-qa")):
        group = evidence.get(prefix + "runner_group", {})
        group_id = group.get("id")
        require(type(group_id) is int and group_id > 0, "runner group ID is missing")
        group_ids.append(group_id)
        require(group.get("name") == expected_name, "wrong runner group")
        require(group.get("allows_public_repositories") is True,
                "runner group cannot serve the public Bypass Gateway repository")
        require(group.get("visibility") == "selected", "runner group is not repository-restricted")
        require(group.get("restricted_to_workflows") is True,
                "runner group is not selected-workflow-restricted")
        repositories = {repo.get("full_name") for repo in evidence.get(prefix + "runner_group_repositories", [])}
        require(repositories == {"Bypass-Labs/bypass-gateway"},
                "runner group repository access is not exactly Bypass-Labs/bypass-gateway")
        workflows = set(evidence.get(prefix + "runner_group_workflows", []))
        require(workflows == {
            "Bypass-Labs/bypass-gateway/.github/workflows/release.yml@refs/heads/main",
            "Bypass-Labs/bypass-gateway/.github/workflows/macos-release-privileged.yml@refs/heads/main",
            "Bypass-Labs/bypass-gateway/.github/workflows/macos-runner-smoke.yml@refs/heads/main",
        }, "runner group selected workflows are not pinned to protected main")
    require(len(set(group_ids)) == 2, "build and QA must use distinct runner groups")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence", required=True, type=pathlib.Path)
    args = parser.parse_args()
    try:
        evidence = json.loads(args.evidence.read_text(encoding="utf-8"))
        validate(evidence)
    except (OSError, json.JSONDecodeError, AuthorityError) as exc:
        print(f"macOS runner authority rejected: {exc}", file=sys.stderr)
        return 1
    print("macOS runner authority accepted")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
