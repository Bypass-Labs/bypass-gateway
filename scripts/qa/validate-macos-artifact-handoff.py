#!/usr/bin/env python3
"""Bind a macOS role handoff to immutable upload outputs before downloading."""

import argparse
import json
import pathlib
import re
import sys


class HandoffError(ValueError):
    pass


def validate(data, *, artifact_id, digest, name, run_id, source):
    if not (re.fullmatch(r'[1-9][0-9]*', artifact_id)
            and re.fullmatch(r'[1-9][0-9]*', run_id)
            and re.fullmatch(r'[0-9a-f]{64}', digest)
            and re.fullmatch(r'[0-9a-f]{40}', source) and name):
        raise HandoffError('missing or malformed producer identity/digest output')
    expected = dict(id=int(artifact_id), name=name, expired=False,
                    digest='sha256:' + digest)
    if any(data.get(key) != value for key, value in expected.items()):
        raise HandoffError('artifact ID, name, expiry or digest differs from producer')
    run = data.get('workflow_run') or {}
    if run.get('id') != int(run_id) or run.get('head_sha') != source:
        raise HandoffError('artifact workflow run or source differs from producer')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--metadata', required=True, type=pathlib.Path)
    for name in ('artifact-id', 'digest', 'name', 'run-id', 'source'):
        parser.add_argument('--' + name, required=True)
    args = vars(parser.parse_args())
    path = args.pop('metadata')
    try:
        validate(json.loads(path.read_text(encoding='utf-8')), **args)
    except (OSError, ValueError, TypeError) as exc:
        print(f'macOS artifact handoff rejected: {exc}', file=sys.stderr)
        return 1
    print('macOS artifact handoff accepted')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
