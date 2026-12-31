"""Tests for local intake scanning, secret exclusion, dedupe, and contradictions."""

from __future__ import annotations

import datetime as dt
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from document_intelligence import run_intake, verify_receipt  # noqa: E402


class TestIntakePipeline(unittest.TestCase):
    def test_full_pipeline_extracts_dedupes_redacts_and_detects_conflicts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            corpus = Path(tmp) / "corpus"
            corpus.mkdir()
            (corpus / "a.md").write_text(
                "\n".join(
                    [
                        "# Alpha Notes",
                        "Relay node is active in sector north.",
                        "Budget cap: 5000 USD",
                        "Decision: Ship calibration build first.",
                        "Action: Tag release before Friday.",
                        "- What cadence works for battery checks?",
                        "DEMO_SECRET_KEY=placeholder_do_not_persist_999",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            (corpus / "b.txt").write_text(
                "\n".join(
                    [
                        "Relay node is paused for gasket swap.",
                        "Budget cap: 7500 USD",
                        "What cadence works for battery checks?",
                        "Who approves final mooring permits?",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            (corpus / "ignore.bin").write_bytes(b"\x00\x01\x02")

            now = dt.datetime(2026, 12, 31, 12, 0, tzinfo=dt.timezone.utc)
            receipt = run_intake(corpus, now=now)

            self.assertEqual(len(receipt["sources"]), 2)
            self.assertEqual(receipt["unsupportedFiles"], ["ignore.bin"])
            self.assertEqual(receipt["secretLikeLinesExcluded"], 1)
            self.assertEqual(receipt["duplicatesSuppressed"], 1)

            types = [c["type"] for c in receipt["candidates"]]
            self.assertEqual(types.count("question"), 2)
            self.assertEqual(types.count("decision"), 1)
            self.assertEqual(types.count("commitment"), 1)

            # Secret text must never appear anywhere in candidates.
            serialized = repr(receipt["candidates"])
            self.assertNotIn("placeholder_do_not_persist_999", serialized)

            # Both polarity and key-value conflicts should be flagged.
            conflict_kinds = {c["kind"] for c in receipt["contradictions"]}
            self.assertEqual(conflict_kinds, {"polarity-conflict", "value-conflict"})

            # Promotion queue stays strictly review-required with zero authority effect.
            self.assertEqual(len(receipt["promotionQueue"]), len(receipt["candidates"]))
            for item in receipt["promotionQueue"]:
                self.assertEqual(item["requestedState"], "review-required")
                self.assertEqual(item["authorityEffect"], "none")
                self.assertTrue(item["requiresOwnerApproval"])

            # Receipt verifies cleanly against live files.
            report = verify_receipt(receipt, source_dir=corpus)
            self.assertTrue(report["valid"])

            # Tampering with a candidate breaks hash verification.
            tampered = dict(receipt)
            tampered["duplicatesSuppressed"] = 99
            bad_report = verify_receipt(tampered)
            self.assertFalse(bad_report["valid"])
            self.assertTrue(any("RECEIPT_HASH_MISMATCH" in e for e in bad_report["errors"]))

            # Modifying a source file triggers REVISION_DRIFT.
            (corpus / "a.md").write_text("changed\n", encoding="utf-8")
            drift_report = verify_receipt(receipt, source_dir=corpus)
            self.assertFalse(drift_report["valid"])
            self.assertTrue(any("REVISION_DRIFT" in e for e in drift_report["errors"]))

    def test_determinism_across_repeated_runs(self) -> None:
        corpus = ROOT / "examples" / "fictional-founder-pack" / "corpus"
        fixed_now = dt.datetime(2026, 12, 31, 0, 0, tzinfo=dt.timezone.utc)
        r1 = run_intake(corpus, now=fixed_now)
        r2 = run_intake(corpus, now=fixed_now)
        self.assertEqual(r1["receiptSha256"], r2["receiptSha256"])
        self.assertEqual(r1["runId"], r2["runId"])


if __name__ == "__main__":
    unittest.main()
