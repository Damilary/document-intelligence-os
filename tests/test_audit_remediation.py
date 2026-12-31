"""Regression coverage for the v0.1.1 audit remediation."""

from __future__ import annotations

import datetime as dt
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if os.environ.get("DOC_INTEL_TEST_SRC") == "1":
    sys.path.insert(0, str(ROOT / "src"))

from document_intelligence import (
    build_intake_plan,
    run_intake,
    verify_manifest,
    verify_receipt,
)
from document_intelligence.hashing import compute_receipt_sha256
from document_intelligence.intake import (
    _detect_contradictions,
    _extract_candidates_from_lines,
)


class TestPathContainment(unittest.TestCase):
    def _request(self, source_path: str) -> dict[str, object]:
        return {
            "intakeId": "AUDIT-01",
            "sourcePath": source_path,
            "sourceKind": "document",
            "sensitivity": "internal",
            "ownerApproved": True,
            "intendedUse": "Security regression test.",
            "targetBrain": "workspace",
            "requestedOperations": ["classify"],
        }

    def test_planner_rejects_parent_and_absolute_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside:
            root = Path(tmp)
            external_file = Path(outside) / "secret.md"
            external_file.write_text("Outside root", encoding="utf-8")
            for unsafe in ("../secret.md", str(external_file), "/etc/passwd", "C:\\Windows\\system.ini", "C:secret.md"):
                with self.subTest(path=unsafe), self.assertRaises(ValueError):
                    build_intake_plan(self._request(unsafe), source_root=root)

    def test_planner_rejects_symlink_escape_when_supported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside:
            root = Path(tmp)
            external_file = Path(outside) / "secret.md"
            external_file.write_text("Outside root", encoding="utf-8")
            link = root / "linked.md"
            try:
                link.symlink_to(external_file)
            except (OSError, NotImplementedError):
                self.skipTest("Symlink creation is not permitted on this platform.")
            with self.assertRaises(ValueError):
                build_intake_plan(self._request("linked.md"), source_root=root)

    def test_intake_rejects_symlinks_when_supported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside:
            root = Path(tmp)
            external_file = Path(outside) / "outside.md"
            external_file.write_text("Outside root", encoding="utf-8")
            try:
                (root / "escape.md").symlink_to(external_file)
            except (OSError, NotImplementedError):
                self.skipTest("Symlink creation is not permitted on this platform.")
            with self.assertRaises(ValueError):
                run_intake(root)

    def test_receipt_verification_rejects_traversal_and_symlink_labels(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside:
            root = Path(tmp)
            outside_file = Path(outside) / "outside.md"
            outside_file.write_text("Outside root", encoding="utf-8")
            receipt = run_intake(root, now=dt.datetime(2026, 12, 31, tzinfo=dt.UTC))
            receipt["sources"] = [{
                "sourceId": "src_bad",
                "sourceLabel": "../outside.md",
                "contentSha256": "0" * 64,
            }]
            receipt["receiptSha256"] = compute_receipt_sha256(receipt)
            report = verify_receipt(receipt, source_dir=root)
            self.assertFalse(report["valid"])
            self.assertTrue(any("SOURCE_PATH_INVALID" in error for error in report["errors"]))

            receipt["sources"][0]["sourceLabel"] = "C:secret.md"
            receipt["receiptSha256"] = compute_receipt_sha256(receipt)
            report = verify_receipt(receipt, source_dir=root)
            self.assertFalse(report["valid"])
            self.assertTrue(any("SOURCE_PATH_INVALID" in error for error in report["errors"]))

            link = root / "link.md"
            try:
                link.symlink_to(outside_file)
            except (OSError, NotImplementedError):
                self.skipTest("Symlink creation is not permitted on this platform.")
            receipt["sources"][0]["sourceLabel"] = "link.md"
            receipt["receiptSha256"] = compute_receipt_sha256(receipt)
            report = verify_receipt(receipt, source_dir=root)
            self.assertFalse(report["valid"])
            self.assertTrue(any("SOURCE_PATH_INVALID" in error for error in report["errors"]))


class TestSecretFilteringAndContradictions(unittest.TestCase):
    def test_secret_prefixes_and_pem_block_never_enter_receipt(self) -> None:
        secret_lines = [
            "Credential: " + "sk" + "-test_123456789abcdef",
            "Project key: " + "sk" + "-proj-" + "123456789abcdef",
            "Plain key value: secret_value_009",
            "GitHub token: " + "ghp" + "_abcdefghijklmnopqrstuvwxyz",
            "Personal token: " + "github_pat" + "_abcdefghijklmnopqrstuvwxyz",
            "AWS access: " + "AKIA" + "1234567890ABCDEF",
            "Google key: " + "AIza" + "1234567890abcdefghijklmnop",
            "Slack bot: " + "xoxb" + "-1234567890-abcdefgh",
            "Slack user: " + "xoxp" + "-1234567890-abcdefgh",
            "DATABASE_URL=postgres://user:pass@example.invalid/db",
            "client_secret: private_value_001",
            "token: standalone_secret_002",
            "- token: markdown_prefixed_secret_010",
            "secret: standalone_secret_003",
            "webhook_secret: webhook_value_004",
            "API note: " + "sk" + "-test_hidden_005",
            "Relay node is active and token: " + "sk" + "-test_hidden_006",
        ]
        text_lines = [
            "Decision: Keep the release gate closed.",
            "-----BEGIN " + "PRIVATE KEY-----",
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC",
            "hidden_key_material_007",
            "-----END " + "PRIVATE KEY-----",
            "Budget cap: " + "sk" + "-test_hidden_008",
            "Budget cap: secret_value_011",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            corpus = Path(tmp)
            (corpus / "a.md").write_text("\n".join(secret_lines + text_lines) + "\n", encoding="utf-8")
            (corpus / "b.md").write_text(
                "Relay node is paused after review.\nBudget cap: 900 USD\n",
                encoding="utf-8",
            )
            receipt = run_intake(corpus, now=dt.datetime(2026, 12, 31, tzinfo=dt.UTC))
            serialized = json.dumps(receipt)
            for marker in [
                "123456789abcdef", "abcdefghijklmnopqrstuvwxyz", "secret_value_009", "standalone_secret",
                "private_value", "webhook_value", "markdown_prefixed_secret_010", "hidden_key_material", "MIIEvQIB",
                "postgres://user:pass", "hidden_005", "hidden_006", "hidden_008", "secret_value_011",
            ]:
                self.assertNotIn(marker, serialized)
            self.assertGreaterEqual(receipt["secretLikeLinesExcluded"], len(secret_lines) + 5)
            for contradiction in receipt["contradictions"]:
                for value in contradiction["values"]:
                    self.assertFalse(any(token in value for token in ("sk-", "ghp_", "github_pat_", "xoxb-", "xoxp-")))
                for evidence in contradiction["evidence"]:
                    self.assertNotIn("token:", evidence["statement"].lower())


    def test_direct_secret_assertions_are_filtered_before_contradiction_creation(self) -> None:
        hidden_value = "sk" + "-test_direct_0123456789"
        assertions = [
            {
                "kind": "key-value",
                "subject": "budget cap",
                "value": "900 USD",
                "statement": "Budget cap: 900 USD",
                "sourceId": "src_a",
                "line": 1,
            },
            {
                "kind": "key-value",
                "subject": "budget cap",
                "value": hidden_value,
                "statement": "Budget cap: " + hidden_value,
                "sourceId": "src_b",
                "line": 1,
            },
        ]
        self.assertEqual(_detect_contradictions(assertions), [])

    def test_three_way_key_value_conflicts_are_all_reported(self) -> None:
        assertions = []
        for idx, value in enumerate(("100", "200", "300", "400"), start=1):
            assertions.append({
                "kind": "key-value",
                "subject": "budget cap",
                "value": value,
                "statement": f"Budget cap: {value}",
                "sourceId": f"src_{idx}",
                "line": 1,
            })
        contradictions = _detect_contradictions(assertions)
        self.assertEqual(len(contradictions), 3)
        self.assertEqual(
            {tuple(item["values"]) for item in contradictions},
            {("100", "200"), ("100", "300"), ("100", "400")},
        )

    def test_non_opposite_polarity_states_are_not_conflicts(self) -> None:
        assertions = [
            {"kind": "polarity", "subject": "project", "value": "active",
             "statement": "Project is active", "sourceId": "a", "line": 1},
            {"kind": "polarity", "subject": "project", "value": "approved",
             "statement": "Project is approved", "sourceId": "b", "line": 1},
        ]
        self.assertEqual(_detect_contradictions(assertions), [])

    def test_negated_polarity_and_three_way_opposing_assertions(self) -> None:
        candidates, _, assertions = _extract_candidates_from_lines(
            ["Project is active", "Project is not active", "Project is approved"],
            "src_a",
            "0" * 64,
        )
        del candidates
        self.assertEqual(assertions[1]["value"], "not:active")
        contradictions = _detect_contradictions(assertions)
        self.assertEqual(len(contradictions), 1)
        self.assertEqual(contradictions[0]["kind"], "polarity-conflict")

        _, _, approved_assertions = _extract_candidates_from_lines(
            ["Project is not approved"],
            "src_b",
            "1" * 64,
        )
        self.assertEqual(approved_assertions[0]["value"], "not:approved")

    def test_negated_active_is_compatible_with_paused(self) -> None:
        _, _, not_active = _extract_candidates_from_lines(
            ["Project is not active"], "src_a", "0" * 64
        )
        _, _, paused = _extract_candidates_from_lines(
            ["Project is paused"], "src_b", "1" * 64
        )
        self.assertEqual(not_active[0]["value"], "not:active")
        self.assertEqual(paused[0]["value"], "paused")
        self.assertEqual(_detect_contradictions(not_active + paused), [])
        self.assertEqual(_detect_contradictions(paused + not_active), [])

    def test_metadata_header_stop_list_avoids_false_conflicts(self) -> None:
        lines = [
            "Date: 2026-01-01", "Date: 2026-01-02",
            "Author: Alice", "Author: Bob",
            "Owner: Alice", "Owner: Bob",
            "Status: Draft", "Status: Active",
            "Updated: Monday", "Updated: Tuesday",
            "Purpose: Planning", "Purpose: Reporting",
        ]
        _, _, assertions = _extract_candidates_from_lines(lines, "src_a", "0" * 64)
        self.assertEqual(assertions, [])
        self.assertEqual(_detect_contradictions(assertions), [])

    def test_bold_markdown_decision_and_action_prefixes_extract(self) -> None:
        candidates, _, _ = _extract_candidates_from_lines(
            ["**Decision:** Retain the review gate.", "- **Action:** Review the updated package."],
            "src_a",
            "0" * 64,
        )
        self.assertEqual([item["type"] for item in candidates], ["decision", "commitment"])


class TestRegisterAndReadSafety(unittest.TestCase):
    def test_deduplication_preserves_also_seen_in_provenance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.md").write_text("What is the confirmed delivery date?\n", encoding="utf-8")
            (root / "b.md").write_text("What is the confirmed delivery date?\n", encoding="utf-8")
            receipt = run_intake(root, now=dt.datetime(2026, 12, 31, tzinfo=dt.UTC))
            self.assertEqual(receipt["duplicatesSuppressed"], 1)
            self.assertEqual(len(receipt["candidates"][0]["alsoSeenIn"]), 1)

    def test_invalid_utf8_replacement_is_explicitly_recorded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "invalid.md").write_bytes(b"Valid line\nInvalid byte: \xff\n")
            receipt = run_intake(root, now=dt.datetime(2026, 12, 31, tzinfo=dt.UTC))
            self.assertEqual(receipt["decodeReplacementFiles"], ["invalid.md"])

    def test_empty_directories_with_same_name_get_distinct_run_ids(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first = root / "one" / "empty"
            second = root / "two" / "empty"
            first.mkdir(parents=True)
            second.mkdir(parents=True)
            fixed = dt.datetime(2026, 12, 31, tzinfo=dt.UTC)
            self.assertNotEqual(run_intake(first, now=fixed)["runId"], run_intake(second, now=fixed)["runId"])

    def test_manifest_rejects_missing_and_unsafe_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest_path = root / "manifest.json"
            manifest = {
                "files": [
                    {"path": "missing.json", "sha256": "0" * 64, "bytes": 0},
                    {"path": "../outside.json", "sha256": "0" * 64, "bytes": 0},
                    {"path": "C:secret.md", "sha256": "0" * 64, "bytes": 0},
                    {"path": str(root / "absolute.json"), "sha256": "0" * 64, "bytes": 0},
                ]
            }
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            report = verify_manifest(manifest_path)
            self.assertFalse(report["valid"])
            self.assertTrue(any("MISSING_FILE" in error for error in report["errors"]))
            self.assertTrue(any("UNSAFE_PATH" in error for error in report["errors"]))

    def test_manifest_rejects_symlink_targets_when_supported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside:
            root = Path(tmp)
            target = Path(outside) / "source.json"
            target.write_text("outside", encoding="utf-8")
            try:
                (root / "link.json").symlink_to(target)
            except (OSError, NotImplementedError):
                self.skipTest("Symlink creation is not permitted on this platform.")
            manifest_path = root / "manifest.json"
            manifest_path.write_text(json.dumps({
                "files": [{"path": "link.json", "sha256": "0" * 64, "bytes": 0}]
            }), encoding="utf-8")
            report = verify_manifest(manifest_path)
            self.assertFalse(report["valid"])
            self.assertTrue(any("SYMLINK_PATH" in error for error in report["errors"]))


if __name__ == "__main__":
    unittest.main()
