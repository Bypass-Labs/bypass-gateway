#!/usr/bin/env python3
"""Fail closed when an R2 HeadObject response differs from release intent."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def validate_metadata(
    head: object,
    *,
    key: str,
    expected_length: int,
    expected_content_type: str | None,
) -> None:
    if not isinstance(head, dict):
        raise ValueError(f"R2 HeadObject response for {key} is not an object")

    actual_length = head.get("ContentLength")
    if (
        isinstance(actual_length, bool)
        or not isinstance(actual_length, int)
        or actual_length != expected_length
    ):
        raise ValueError(
            f"R2 object length mismatch for {key}: "
            f"expected {expected_length}, got {actual_length!r}"
        )

    if expected_content_type is not None:
        actual_content_type = head.get("ContentType")
        if actual_content_type != expected_content_type:
            raise ValueError(
                f"R2 object Content-Type mismatch for {key}: "
                f"expected {expected_content_type!r}, got {actual_content_type!r}"
            )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--head-json", type=Path, required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--expected-length", type=int, required=True)
    parser.add_argument("--expected-content-type")
    args = parser.parse_args()

    try:
        with args.head_json.open(encoding="utf-8") as source:
            head = json.load(source)
        validate_metadata(
            head,
            key=args.key,
            expected_length=args.expected_length,
            expected_content_type=args.expected_content_type,
        )
    except (OSError, json.JSONDecodeError, ValueError) as error:
        print(
            f"R2 object metadata verification failed: {error}",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
