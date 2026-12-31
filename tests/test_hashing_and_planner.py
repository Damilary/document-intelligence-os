"""Tests for SHA-256 hashing, revision locking, and intake planning."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from document_intelligence import (  # noqa: E402
    build_intake_plan,
    canonical_json_bytes,
    sha256_file,
    sha256_text,
    verify_source_revision_lock,
)


class TestHashingAndRevisionLock(unittest.TestCase):
    def test_canonical_json_key_order_is_deterministic(self) -> None:
        a = canonical_json_bytes({"b": 2, "a": 1})
        b = canonical_json_bytes({"a": 1, "b": 2})
        self.assertEqual(a, b)
        self.assertEqual(a, b'{"a":1,"b":2}')

    def test_revision_lock_detects_match_drift_and_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            doc = Path(tmp) / "note.md"
            doc.write_text("Original content.\n", encoding="utf-8")
            digest = sha256_file(doc)

            ok = verify_source_revision_lock(digest, doc)
            self.assertTrue(ok["locked"])
            self.assertEqual(ok["reason"], "MATCH")

            doc.write_text("Modified content.\n", encoding="utf-8")
            drifted = verify_source_revision_lock(digest, doc)
            self.assertFalse(drifted["locked"])
            self.assertEqual(drifted["reason"], "REVISION_DRIFT")

            missing = verify_source_revision_lock(digest, Path(tmp) / "absent.md")
            self.assertFalse(missing["locked"])
            self.assertEqual(missing["reason"], "SOURCE_MISSING")

    def test_sha256_text_known_vector(self) -> None:
        self.assertEqual(
            sha256_text("hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
        )


class TestIntakePlanner(unittest.TestCase):
    def _base_request(self, **overrides: object) -> dict[str, object]:
        req: dict[str, object] = {
            "intakeId": "TEST-01",
            "sourcePath": "doc.md",
            "sourceKind": "document",
            "sensitivity": "internal",
            "ownerApproved": True,
            "intendedUse": "Unit test routing.",
            "targetBrain": "enterprise",
            "requestedOperations": ["classify", "route", "review"],
        }
        req.update(overrides)
        return req

    def test_routed_internal_document_preserves_zero_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            doc = Path(tmp) / "doc.md"
            doc.write_text("# Sample\n", encoding="utf-8")
            plan = build_intake_plan(
                self._base_request(),
                source_root=Path(tmp),
                observed_at="2026-12-31T00:00:00.000Z",
            )
            self.assertEqual(plan["state"], "routed")
            self.assertEqual(plan["route"]["targetBrain"], "enterprise")
            self.assertTrue(plan["route"]["repositoryPromotionAllowed"])
            self.assertEqual(plan["source"]["sha256"], sha256_file(doc))
            self.assertEqual(
                plan["boundaries"],
                {
                    "externalCalls": 0,
                    "cloudWrites": 0,
                    "automaticPromotions": 0,
                    "sourceMutations": 0,
                },
            )

    def test_restricted_source_blocked_from_enterprise_brain(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            doc = Path(tmp) / "doc.md"
            doc.write_text("Private note\n", encoding="utf-8")
            plan = build_intake_plan(
                self._base_request(sensitivity="restricted"),
                source_root=Path(tmp),
            )
            self.assertEqual(plan["state"], "blocked")
            self.assertEqual(plan["route"]["targetBrain"], "quarantine")
            self.assertFalse(plan["route"]["repositoryPromotionAllowed"])
            self.assertIn("RESTRICTED_SOURCE_BLOCKED_FROM_ENTERPRISE_BRAIN", plan["hardStops"])
            self.assertIn("enforce-private-storage", plan["requiredGates"])
            self.assertIn("redact-secret-like-lines", plan["requiredGates"])

    def test_unapproved_confidential_source_is_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            doc = Path(tmp) / "doc.md"
            doc.write_text("Sensitive note\n", encoding="utf-8")
            plan = build_intake_plan(
                self._base_request(sensitivity="confidential", ownerApproved=False, targetBrain="personal"),
                source_root=Path(tmp),
            )
            self.assertEqual(plan["state"], "blocked")
            self.assertIn("OWNER_APPROVAL_REQUIRED_FOR_SENSITIVE_SOURCE", plan["hardStops"])

    def test_missing_file_blocks_plan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plan = build_intake_plan(self._base_request(), source_root=Path(tmp))
            self.assertEqual(plan["state"], "blocked")
            self.assertIn("SOURCE_FILE_NOT_FOUND", plan["hardStops"])

    def test_missing_required_fields_raises(self) -> None:
        with self.assertRaises(ValueError):
            build_intake_plan({"intakeId": "BROKEN"})


if __name__ == "__main__":
    unittest.main()
