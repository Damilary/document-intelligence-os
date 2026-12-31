"""Command-line interface for document-intelligence-os."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path
from typing import Any

from ._version import __version__
from .intake import run_intake, verify_receipt
from .planner import build_intake_plan
from .register import build_answer_register, verify_manifest, write_register_bundle


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _parse_as_of(value: str | None) -> dt.datetime | None:
    if value is None:
        return None
    try:
        parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("--as-of must be an ISO-8601 timestamp with a timezone.") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("--as-of must include a timezone, for example 2026-12-31T00:00:00Z.")
    return parsed.astimezone(dt.timezone.utc)


def _enforce_intake_plan(plan_path: Path) -> dict[str, Any]:
    plan = _read_json(plan_path)
    if plan.get("state") != "routed":
        raise ValueError("Intake plan is blocked or is not in the routed state.")
    source = plan.get("source", {})
    if source.get("ownerApproved") is not True:
        raise ValueError("Intake plan requires explicit owner approval.")
    if source.get("sensitivity") == "restricted":
        raise ValueError("Restricted sources cannot be processed by this intake command.")
    if plan.get("hardStops"):
        raise ValueError("Intake plan contains hard stops.")
    boundaries = plan.get("boundaries", {})
    for key in ("externalCalls", "cloudWrites", "automaticPromotions", "sourceMutations"):
        if boundaries.get(key) != 0:
            raise ValueError(f"Intake plan boundary violation: {key} must be 0.")
    return plan


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="doc-intel",
        description="Deterministic, local-first document intelligence engine.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_plan = sub.add_parser("plan", help="Route an intake request JSON into a fail-closed plan.")
    p_plan.add_argument("--request", required=True, type=Path, help="Path to intake request JSON.")
    p_plan.add_argument("--source-root", type=Path, default=None, help="Optional root directory for relative sourcePath.")
    p_plan.add_argument("--output", type=Path, default=None, help="Optional output path for plan JSON.")

    p_intake = sub.add_parser("intake", help="Scan a corpus directory and emit a SHA-256-locked receipt.")
    p_intake.add_argument("--source", required=True, type=Path, help="Directory containing .md/.txt files.")
    p_intake.add_argument("--output", required=True, type=Path, help="Output path for receipt JSON.")
    p_intake.add_argument("--stale-after-days", type=int, default=180, help="Staleness threshold in days.")
    p_intake.add_argument(
        "--as-of",
        default=None,
        help="ISO-8601 timestamp with timezone, used as receipt creation time for deterministic runs.",
    )
    p_intake.add_argument(
        "--plan",
        type=Path,
        default=None,
        help="Optional approved intake plan; blocked, unapproved, or restricted plans are rejected.",
    )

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

    try:
        if args.command == "plan":
            plan = build_intake_plan(_read_json(args.request), source_root=args.source_root)
            if args.output:
                _write_json(args.output, plan)
            else:
                print(json.dumps(plan, indent=2, ensure_ascii=False))
            return 0 if plan["state"] == "routed" else 2

        if args.command == "intake":
            if args.plan is not None:
                _enforce_intake_plan(args.plan)
            receipt = run_intake(
                args.source,
                stale_after_days=args.stale_after_days,
                now=_parse_as_of(args.as_of),
            )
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
    except (FileNotFoundError, json.JSONDecodeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
