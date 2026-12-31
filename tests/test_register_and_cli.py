"""Tests for classified answer register building, manifests, and CLI."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from document_intelligence import (  # noqa: E402
    build_answer_register,
    cli,
    render_register_markdown,
    run_intake,
    verify_manifest,
)
from document_intelligence.register import write_register_bundle  # noqa: E402


class TestRegisterAndCLI(unittest.TestCase):
    def setUp(self) -> None:
        self.demo_dir = ROOT / "examples" / "fictional-founder-pack"
        self.receipt = run_intake(self.demo_dir / "corpus")
        self.answers = json.loads((self.demo_dir / "answers.json").read_text(encoding="utf-8"))
        self.evidence = json.loads((self.demo_dir / "evidence.json").read_text(encoding="utf-8"))

    def test_build_register_maps_all_questions_and_locks_manifest(self) -> None:
        reg = build_answer_register(
            self.receipt,
            self.answers,
            self.evidence,
            title="Harborline Studio Register",
            generated_at="2026-12-31T00:00:00.000Z",
        )
        self.assertEqual(reg["mappedQuestions"], 6)
        self.assertEqual(reg["automaticPromotions"], 0)
        self.assertEqual(reg["providerCalls"], 0)
        self.assertEqual(sum(reg["counts"].values()), 6)
        self.assertEqual(reg["counts"]["VERIFIED_CURRENT"], 1)
        self.assertEqual(reg["counts"]["STRONG_INFERENCE"], 2)
        self.assertEqual(reg["counts"]["OWNER_ONLY_UNKNOWN"], 2)
        self.assertEqual(reg["counts"]["RESEARCH_REQUIRED"], 1)

        md = render_register_markdown(reg)
        self.assertIn("# Harborline Studio Register", md)
        self.assertIn("VERIFIED_CURRENT: 1", md)

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            write_register_bundle(reg, out_dir)
            manifest_path = out_dir / "answer-register.manifest.json"
            self.assertTrue(verify_manifest(manifest_path)["valid"])

            # Mutating generated Markdown invalidates the manifest.
            (out_dir / "answer-register.md").write_text("tampered\n", encoding="utf-8")
            bad = verify_manifest(manifest_path)
            self.assertFalse(bad["valid"])

    def test_owner_only_unknown_requires_non_none_gate(self) -> None:
        bad_answers = dict(self.answers)
        first_q = next(c["candidateId"] for c in self.receipt["candidates"] if c["type"] == "question")
        bad_answers[first_q] = {
            "classification": "OWNER_ONLY_UNKNOWN",
            "answer": "Unknown value.",
            "evidenceBasis": ["E1"],
            "promotionOrInputGate": "NONE",
        }
        with self.assertRaises(ValueError):
            build_answer_register(self.receipt, bad_answers, self.evidence)

    def test_missing_answer_or_unknown_evidence_fails_closed(self) -> None:
        incomplete = dict(self.answers)
        incomplete.pop(next(iter(incomplete)))
        with self.assertRaises(ValueError):
            build_answer_register(self.receipt, incomplete, self.evidence)

        bad_ev = dict(self.answers)
        key = next(iter(bad_ev))
        bad_ev[key] = dict(bad_ev[key], evidenceBasis=["UNKNOWN_EVIDENCE_ID"])
        with self.assertRaises(ValueError):
            build_answer_register(self.receipt, bad_ev, self.evidence)

    def test_cli_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            plan_out = tmp_path / "plan.json"
            receipt_out = tmp_path / "receipt.json"
            reg_dir = tmp_path / "reg"

            self.assertEqual(
                cli.main(
                    [
                        "plan",
                        "--request", str(self.demo_dir / "intake-request.json"),
                        "--source-root", str(self.demo_dir),
                        "--output", str(plan_out),
                    ]
                ),
                0,
            )
            self.assertEqual(
                cli.main(
                    [
                        "intake",
                        "--source", str(self.demo_dir / "corpus"),
                        "--output", str(receipt_out),
                    ]
                ),
                0,
            )
            self.assertEqual(
                cli.main(
                    [
                        "verify-receipt",
                        "--receipt", str(receipt_out),
                        "--source", str(self.demo_dir / "corpus"),
                    ]
                ),
                0,
            )
            self.assertEqual(
                cli.main(
                    [
                        "build-register",
                        "--receipt", str(receipt_out),
                        "--answers", str(self.demo_dir / "answers.json"),
                        "--evidence", str(self.demo_dir / "evidence.json"),
                        "--output-dir", str(reg_dir),
                    ]
                ),
                0,
            )
            self.assertEqual(
                cli.main(
                    [
                        "verify-manifest",
                        "--manifest", str(reg_dir / "answer-register.manifest.json"),
                    ]
                ),
                0,
            )


if __name__ == "__main__":
    unittest.main()
