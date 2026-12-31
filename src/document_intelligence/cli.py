"""Command-line interface for document-intelligence-os."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from .intake import run_intake, verify_receipt
from .planner import build_intake_plan
from .register import build_answer_register, verify_manifest, write_register_bundle


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="doc-intel",
        description="Deterministic, local-first document intelligence engine.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_plan = sub.add_parser("plan", help="Route an intake request JSON into a fail-closed plan.")
    p_plan.add_argument("--request", required=True, type=Path, help="Path to intake request JSON.")
    p_plan.add_argument("--source-root", type=Path, default=None, help="Optional root directory for relative sourcePath.")
    p_plan.add_argument("--output", type=Path, default=None, help="Optional output path for plan JSON.")

    p_intake = sub.add_parser("intake", help="Scan a corpus directory and emit a SHA-256-locked receipt.")
    p_intake.add_argument("--source", required=True, type=Path, help="Directory containing .md/.txt files.")
    p_intake.add_argument("--output", required=True, type=Path, help="Output path for receipt JSON.")
    p_intake.add_argument("--stale-after-days", type=int, default=180, help="Staleness threshold in days.")

    p_verify = sub.add_parser("verify-receipt", help="Verify receipt integrity and optional source revision locks.")
    p_verify.add_argument("--receipt", required=True, type=Path, help="Path to receipt JSON.")
    p_verify.add_argument("--source", type=Path, default=None, help="Optional corpus directory to verify locks.")

    p_reg = sub.add_parser("build-register", help="Build a classified answer register bundle from a receipt.")
    p_reg.add_argument("--receipt", required=True, type=Path, help="Path to receipt JSON.")
    p_reg.add_argument("--answers", required=True, type=Path, help="Path to answers JSON keyed by candidateId.")
    p_reg.add_argument("--evidence", required=True, type=Path, help="Path to evidence register JSON.")
    p_reg.add_argument("--output-dir", required=True, type=Path, help="Directory to write register JSON, MD, manifest.")
    p_reg.add_argument("--basename", default="answer-register", help="Base filename for bundle outputs.")
    p_reg.add_argument("--title", default="Document Intelligence Answer Register", help="Markdown register title.")

    p_man = sub.add_parser("verify-manifest", help="Verify SHA-256 integrity of a generated register bundle.")
    p_man.add_argument("--manifest", required=True, type=Path, help="Path to manifest JSON.")

    args = parser.parse_args(argv)

    if args.command == "plan":
        plan = build_intake_plan(_read_json(args.request), source_root=args.source_root)
        if args.output:
            _write_json(args.output, plan)
        else:
            print(json.dumps(plan, indent=2, ensure_ascii=False))
        return 0 if plan["state"] == "routed" else 2

    if args.command == "intake":
        receipt = run_intake(args.source, stale_after_days=args.stale_after_days)
        _write_json(args.output, receipt)
        print(
            json.dumps(
                {
                    "runId": receipt["runId"],
                    "sources": len(receipt["sources"]),
                    "candidates": len(receipt["candidates"]),
                    "duplicatesSuppressed": receipt["duplicatesSuppressed"],
                    "contradictions": len(receipt["contradictions"]),
                    "secretLikeLinesExcluded": receipt["secretLikeLinesExcluded"],
                    "receiptSha256": receipt["receiptSha256"],
                },
                indent=2,
            )
        )
        return 0

    if args.command == "verify-receipt":
        report = verify_receipt(_read_json(args.receipt), source_dir=args.source)
        print(json.dumps(report, indent=2))
        return 0 if report["valid"] else 1

    if args.command == "build-register":
        register = build_answer_register(
            _read_json(args.receipt),
            _read_json(args.answers),
            _read_json(args.evidence),
            title=args.title,
        )
        manifest = write_register_bundle(register, args.output_dir, basename=args.basename)
        print(json.dumps(manifest, indent=2))
        return 0

    if args.command == "verify-manifest":
        report = verify_manifest(args.manifest)
        print(json.dumps(report, indent=2))
        return 0 if report["valid"] else 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
