"""Tests for answer registers, manifest integrity, and CLI behavior."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if os.environ.get("DOC_INTEL_TEST_SRC") == "1":
    sys.path.insert(0, str(ROOT / "src"))

from document_intelligence import build_answer_register, cli, render_register_markdown, run_intake, verify_manifest  # noqa: E402
from document_intelligence.register import write_register_bundle  # noqa: E402


class TestRegisterAndCLI(unittest.TestCase):
    def setUp(self) -> None:
        self.demo_dir = ROOT / "examples" / "fictional-founder-pack"
        self.receipt = run_intake(self.demo_dir / "corpus")
        self.answers = json.loads((self.demo_dir / "answers.json").read_text(encoding="utf-8"))
        self.evidence = json.loads((self.demo_dir / "evidence.json").read_text(encoding="utf-8"))

    def test_build_register_maps_all_questions_and_locks_manifest(self) -> None:
        reg = build_answer_register(
            self.receipt, self.answers, self.evidence,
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
        self.assertEqual(set(reg["boundaries"].values()), {0})

        md = render_register_markdown(reg)
        self.assertIn("# Harborline Studio Register", md)
        self.assertIn("VERIFIED_CURRENT: 1", md)

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            write_register_bundle(reg, out_dir)
            manifest_path = out_dir / "answer-register.manifest.json"
            self.assertTrue(verify_manifest(manifest_path)["valid"])
            (out_dir / "answer-register.md").write_text("tampered\n", encoding="utf-8")
            self.assertFalse(verify_manifest(manifest_path)["valid"])

    def test_owner_only_unknown_requires_non_none_gate(self) -> None:
        bad = dict(self.answers)
        candidate_id = next(c["candidateId"] for c in self.receipt["candidates"] if c["type"] == "question")
        bad[candidate_id] = {
            "classification": "OWNER_ONLY_UNKNOWN", "answer": "Unknown value.",
            "evidenceBasis": ["E1"], "promotionOrInputGate": "NONE",
        }
        with self.assertRaises(ValueError):
            build_answer_register(self.receipt, bad, self.evidence)

    def test_missing_answer_or_unknown_evidence_fails_closed(self) -> None:
        incomplete = dict(self.answers)
        incomplete.pop(next(iter(incomplete)))
        with self.assertRaises(ValueError):
            build_answer_register(self.receipt, incomplete, self.evidence)
        invalid = dict(self.answers)
        key = next(iter(invalid))
        invalid[key] = dict(invalid[key], evidenceBasis=["UNKNOWN_EVIDENCE_ID"])
        with self.assertRaises(ValueError):
            build_answer_register(self.receipt, invalid, self.evidence)

    def test_orphan_answer_is_rejected(self) -> None:
        answers = dict(self.answers)
        answers["cand_orphan"] = {
            "classification": "VERIFIED_CURRENT", "answer": "Orphan",
            "evidenceBasis": ["E1"], "promotionOrInputGate": "NONE",
        }
        with self.assertRaisesRegex(ValueError, "Orphan answers"):
            build_answer_register(self.receipt, answers, self.evidence)

    def test_tampered_receipt_and_nonzero_boundary_are_rejected(self) -> None:
        tampered = dict(self.receipt)
        tampered["createdAt"] = "2027-01-01T00:00:00Z"
        with self.assertRaisesRegex(ValueError, "Invalid receipt"):
            build_answer_register(tampered, self.answers, self.evidence)
        invalid_boundary = dict(self.receipt)
        invalid_boundary["boundaries"] = dict(self.receipt["boundaries"], llmCalls=1)
        from document_intelligence.hashing import compute_receipt_sha256
        invalid_boundary["receiptSha256"] = compute_receipt_sha256(invalid_boundary)
        with self.assertRaisesRegex(ValueError, "BOUNDARY_VIOLATION"):
            build_answer_register(invalid_boundary, self.answers, self.evidence)

    def test_markdown_escapes_evidence_and_gate_cells(self) -> None:
        reg = build_answer_register(self.receipt, self.answers, self.evidence)
        reg["entries"][0]["evidenceBasis"] = ["E1|injected"]
        reg["entries"][0]["promotionOrInputGate"] = "Gate|injected"
        md = render_register_markdown(reg)
        self.assertIn("E1\\|injected", md)
        self.assertIn("Gate\\|injected", md)

    def test_cli_end_to_end_with_as_of_and_approved_plan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plan_out = root / "plan.json"
            receipt_out = root / "receipt.json"
            register_dir = root / "register"
            request_path = self.demo_dir / "intake-request.json"
            corpus_path = self.demo_dir / "corpus"
            plan_args = [
                "plan", "--request", str(request_path),
                "--source-root", str(self.demo_dir), "--output", str(plan_out),
            ]
            self.assertEqual(cli.main(plan_args), 0)
            as_of = "2026-12-31T00:00:00Z"
            intake_args = [
                "intake", "--source", str(corpus_path), "--output", str(receipt_out),
                "--plan", str(plan_out), "--as-of", as_of,
            ]
            self.assertEqual(cli.main(intake_args), 0)
            first_hash = json.loads(receipt_out.read_text(encoding="utf-8"))["receiptSha256"]
            self.assertEqual(cli.main(intake_args), 0)
            second_hash = json.loads(receipt_out.read_text(encoding="utf-8"))["receiptSha256"]
            self.assertEqual(first_hash, second_hash)
            self.assertEqual(cli.main([
                "verify-receipt", "--receipt", str(receipt_out), "--source", str(corpus_path),
            ]), 0)
            self.assertEqual(cli.main([
                "build-register", "--receipt", str(receipt_out),
                "--answers", str(self.demo_dir / "answers.json"),
                "--evidence", str(self.demo_dir / "evidence.json"),
                "--output-dir", str(register_dir),
            ]), 0)
            self.assertEqual(cli.main([
                "verify-manifest", "--manifest", str(register_dir / "answer-register.manifest.json"),
            ]), 0)

    def test_cli_returns_two_without_traceback_for_invalid_plan_and_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            corpus = root / "corpus"
            corpus.mkdir()
            (corpus / "safe.md").write_text("A safe note.\n", encoding="utf-8")
            blocked = root / "blocked.json"
            blocked.write_text('{"state":"blocked"}', encoding="utf-8")
            self.assertEqual(cli.main([
                "intake", "--source", str(corpus), "--output", str(root / "receipt.json"),
                "--plan", str(blocked),
            ]), 2)
            invalid = root / "invalid.json"
            invalid.write_text("{broken", encoding="utf-8")
            self.assertEqual(cli.main([
                "verify-receipt", "--receipt", str(invalid),
            ]), 2)


if __name__ == "__main__":
    unittest.main()
