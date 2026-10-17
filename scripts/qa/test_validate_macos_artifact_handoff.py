import importlib.util
import pathlib
import unittest

SPEC = importlib.util.spec_from_file_location(
    'handoff', pathlib.Path(__file__).with_name('validate-macos-artifact-handoff.py'))
handoff = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(handoff)


class HandoffTests(unittest.TestCase):
    def evidence(self):
        return dict(id=42, name='macos-artifacts', expired=False,
                    digest='sha256:' + 'b' * 64,
                    workflow_run=dict(id=123, head_sha='a' * 40))

    def validate(self, data, **overrides):
        expected = dict(artifact_id='42', digest='b' * 64,
                        name='macos-artifacts', run_id='123', source='a' * 40)
        expected.update(overrides)
        handoff.validate(data, **expected)

    def test_accepts_exact_producer_output(self):
        self.validate(self.evidence())

    def test_rejects_wrong_identity_digest_run_source_or_expired(self):
        changes = [('id', 43), ('name', 'other'), ('expired', True),
                   ('digest', 'sha256:' + 'c' * 64),
                   ('workflow_run', dict(id=124, head_sha='a' * 40)),
                   ('workflow_run', dict(id=123, head_sha='c' * 40))]
        for key, value in changes:
            with self.subTest(key=key, value=value):
                data = self.evidence()
                data[key] = value
                with self.assertRaises(handoff.HandoffError):
                    self.validate(data)

    def test_rejects_missing_or_malformed_producer_outputs(self):
        for key, value in [('artifact_id', ''), ('artifact_id', '-1'),
                           ('digest', ''), ('digest', 'b' * 63),
                           ('run_id', ''), ('source', ''), ('name', '')]:
            with self.subTest(key=key):
                with self.assertRaises(handoff.HandoffError):
                    self.validate(self.evidence(), **{key: value})

    def test_missing_metadata_does_not_default_to_success(self):
        for key in self.evidence():
            data = self.evidence()
            del data[key]
            with self.subTest(key=key), self.assertRaises(handoff.HandoffError):
                self.validate(data)
