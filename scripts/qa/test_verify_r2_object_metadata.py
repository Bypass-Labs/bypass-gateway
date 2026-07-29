import importlib.util
import pathlib
import unittest


REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
VALIDATOR_PATH = (
    REPO_ROOT / "scripts" / "release" / "verify-r2-object-metadata.py"
)
SPEC = importlib.util.spec_from_file_location("verify_r2_object_metadata", VALIDATOR_PATH)
assert SPEC and SPEC.loader
VALIDATOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VALIDATOR)


class R2ObjectMetadataTests(unittest.TestCase):
    def test_exact_length_and_content_type_pass(self) -> None:
        VALIDATOR.validate_metadata(
            {"ContentLength": 123, "ContentType": "application/x-xar"},
            key="v1.2.3/wcf-client-macos-universal.pkg",
            expected_length=123,
            expected_content_type="application/x-xar",
        )

    def test_missing_or_wrong_content_type_fails(self) -> None:
        for actual in (None, "application/octet-stream"):
            with self.subTest(actual=actual):
                head = {"ContentLength": 123}
                if actual is not None:
                    head["ContentType"] = actual
                with self.assertRaisesRegex(ValueError, "Content-Type mismatch"):
                    VALIDATOR.validate_metadata(
                        head,
                        key="latest/wcf-client-macos-universal.pkg",
                        expected_length=123,
                        expected_content_type="application/x-xar",
                    )

    def test_missing_wrong_or_non_integer_length_fails(self) -> None:
        for actual in (None, 122, "123", True):
            with self.subTest(actual=actual):
                head = {"ContentType": "application/x-xar"}
                if actual is not None:
                    head["ContentLength"] = actual
                with self.assertRaisesRegex(ValueError, "length mismatch"):
                    VALIDATOR.validate_metadata(
                        head,
                        key="v1.2.3/wcf-client-macos-universal.pkg",
                        expected_length=123,
                        expected_content_type="application/x-xar",
                    )

    def test_non_object_head_document_fails(self) -> None:
        with self.assertRaisesRegex(ValueError, "is not an object"):
            VALIDATOR.validate_metadata(
                [],
                key="latest/version.json",
                expected_length=123,
                expected_content_type=None,
            )


if __name__ == "__main__":
    unittest.main()
