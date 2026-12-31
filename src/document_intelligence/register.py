"""Classified question-to-answer register builder with SHA-256 revision locking."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path, PureWindowsPath
from typing import Any

from ._version import SCHEMA_VERSION
from .hashing import sha256_bytes, sha256_file
from .intake import verify_receipt

CLASSIFICATIONS: tuple[str, ...] = (
    "VERIFIED_CURRENT",
    "STRONG_INFERENCE",
    "OWNER_ONLY_UNKNOWN",
    "RESEARCH_REQUIRED",
)

CLASSIFICATION_DEFINITIONS: dict[str, str] = {
    "VERIFIED_CURRENT": (
        "Supported directly by inspected current canonical evidence or verifiable local outputs."
    ),
    "STRONG_INFERENCE": (
        "High-confidence synthesis of repeated signals and architecture; not a settled fact or authority grant."
    ),
    "OWNER_ONLY_UNKNOWN": (
        "Materially depends on private owner data or a human decision absent from admitted evidence."
    ),
    "RESEARCH_REQUIRED": (
        "Depends on a time-sensitive external fact requiring primary-source research before use."
    ),
}


def _utc_now_iso() -> str:
    return dt.datetime.now(dt.UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def build_answer_register(
    receipt: dict[str, Any],
    answers_by_id: dict[str, dict[str, Any]],
    evidence_register: dict[str, str],
    *,
    title: str = "Document Intelligence Answer Register",
    scope: str = "Derived review register; advisory until explicit owner review and promotion.",
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Map every question candidate in a receipt to a classified, evidence-backed answer.

    Fails closed if any question is missing an answer, uses an invalid classification,
    references an unknown evidence ID, or omits a required gate on OWNER_ONLY_UNKNOWN.
    """
    receipt_report = verify_receipt(receipt)
    if not receipt_report["valid"]:
        raise ValueError(f"Invalid receipt: {receipt_report['errors']}")
    required_boundaries = (
        "providerCalls", "llmCalls", "cloudWrites",
        "automaticPromotions", "rawSourceBodiesPersisted",
    )
    for boundary in required_boundaries:
        if receipt.get("boundaries", {}).get(boundary) != 0:
            raise ValueError(f"Receipt boundary violation: {boundary} must be 0.")

    questions = [cand for cand in receipt.get("candidates", []) if cand.get("type") == "question"]
    question_ids = {cand["candidateId"] for cand in questions}
    orphan_answers = sorted(set(answers_by_id) - question_ids)
    if orphan_answers:
        raise ValueError(f"Orphan answers do not match question candidate IDs: {orphan_answers}")
    if not questions:
        raise ValueError("Receipt contains no question candidates to map.")

    allowed = set(CLASSIFICATIONS)
    entries: list[dict[str, Any]] = []
    source_revisions = {
        src["sourceId"]: src["contentSha256"] for src in receipt.get("sources", [])
    }

    for idx, candidate in enumerate(questions, start=1):
        cand_id = candidate["candidateId"]
        if cand_id not in answers_by_id:
            raise ValueError(f"Missing answer for question candidate {cand_id} (Q{idx}).")

        answer_item = answers_by_id[cand_id]
        classification = answer_item.get("classification")
        if classification not in allowed:
            raise ValueError(
                f"Invalid classification '{classification}' at Q{idx} ({cand_id}). Allowed: {CLASSIFICATIONS}"
            )

        answer_text = str(answer_item.get("answer", "")).strip()
        if not answer_text:
            raise ValueError(f"Empty answer text at Q{idx} ({cand_id}).")

        basis = answer_item.get("evidenceBasis", [])
        if not isinstance(basis, list) or not basis:
            raise ValueError(f"Missing evidenceBasis list at Q{idx} ({cand_id}).")
        unknown_evidence = [ref for ref in basis if ref not in evidence_register]
        if unknown_evidence:
            raise ValueError(
                f"Unknown evidence IDs {unknown_evidence} referenced at Q{idx} ({cand_id})."
            )

        gate = str(answer_item.get("promotionOrInputGate", "NONE")).strip() or "NONE"
        if classification == "OWNER_ONLY_UNKNOWN" and gate == "NONE":
            raise ValueError(
                f"OWNER_ONLY_UNKNOWN entry at Q{idx} ({cand_id}) must specify a non-NONE promotionOrInputGate."
            )

        expected_rev = source_revisions.get(candidate["sourceId"])
        if expected_rev and candidate.get("sourceRevisionSha256") != expected_rev:
            raise ValueError(
                f"Revision lock mismatch for candidate {cand_id}: "
                f"{candidate.get('sourceRevisionSha256')} != {expected_rev}"
            )

        entries.append(
            {
                "questionNumber": idx,
                "questionId": cand_id,
                "sourceId": candidate["sourceId"],
                "sourceRevisionSha256": candidate["sourceRevisionSha256"],
                "sourceLineStart": candidate["lineStart"],
                "sourceLineEnd": candidate["lineEnd"],
                "question": candidate["statement"],
                "classification": classification,
                "answer": answer_text,
                "evidenceBasis": list(basis),
                "promotionOrInputGate": gate,
            }
        )

    counts = {
        status: sum(1 for entry in entries if entry["classification"] == status)
        for status in CLASSIFICATIONS
    }

    return {
        "schemaVersion": SCHEMA_VERSION,
        "title": title,
        "generatedAt": generated_at or _utc_now_iso(),
        "sourceRunId": receipt["runId"],
        "sourceReceiptSha256": receipt["receiptSha256"],
        "sourceRevisions": source_revisions,
        "scope": scope,
        "classificationDefinitions": dict(CLASSIFICATION_DEFINITIONS),
        "evidenceRegister": dict(evidence_register),
        "counts": counts,
        "mappedQuestions": len(entries),
        "automaticPromotions": 0,
        "providerCalls": 0,
        "boundaries": {
            "providerCalls": 0,
            "llmCalls": 0,
            "cloudWrites": 0,
            "automaticPromotions": 0,
            "rawSourceBodiesPersisted": 0,
        },
        "entries": entries,
    }


def _escape_md_cell(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\r\n", " ").replace("\n", " ")


def render_register_markdown(register: dict[str, Any]) -> str:
    """Render an answer register JSON object as a readable Markdown table."""
    lines = [
        f"# {register['title']}",
        "",
        f"**Generated:** {register['generatedAt']}",
        "",
        f"**Boundary:** {register['scope']}",
        "",
        f"**Source run:** `{register['sourceRunId']}`",
        "",
        f"**Source receipt SHA-256:** `{register['sourceReceiptSha256']}`",
        "",
        f"**Coverage:** {register['mappedQuestions']}/{register['mappedQuestions']} explicit questions mapped.",
        "",
        "## Classification counts",
        "",
    ]
    for status, count in register["counts"].items():
        lines.append(f"- {status}: {count}")

    lines.extend(["", "## Evidence register", ""])
    for ev_id, desc in register["evidenceRegister"].items():
        lines.append(f"- **{ev_id}:** {desc}")

    lines.extend(
        [
            "",
            "## Complete mapping",
            "",
            "| Q | Candidate ID | Line | Question | Classification | Answer | Evidence | Gate |",
            "|---:|---|---:|---|---|---|---|---|",
        ]
    )
    for entry in register["entries"]:
        lines.append(
            "| "
            + " | ".join(
                [
                    f"{entry['questionNumber']:03d}",
                    f"`{entry['questionId']}`",
                    str(entry["sourceLineStart"]),
                    _escape_md_cell(entry["question"]),
                    entry["classification"],
                    _escape_md_cell(entry["answer"]),
                    _escape_md_cell(", ".join(entry["evidenceBasis"])),
                    _escape_md_cell(entry["promotionOrInputGate"]),
                ]
            )
            + " |"
        )

    lines.extend(
        [
            "",
            "## Interpretation rule",
            "",
            (
                "A STRONG_INFERENCE entry is a reasoned synthesis, not a settled fact or authority grant. "
                "An OWNER_ONLY_UNKNOWN entry stays unknown until the owner supplies it through an approved lane. "
                "A RESEARCH_REQUIRED entry requires fresh primary-source verification when active."
            ),
            "",
        ]
    )
    return "\n".join(lines)


def write_register_bundle(
    register: dict[str, Any],
    output_dir: Path,
    basename: str = "answer-register",
) -> dict[str, Any]:
    """Write register JSON, Markdown, and a SHA-256-locked manifest to output_dir."""
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / f"{basename}.json"
    md_path = output_dir / f"{basename}.md"
    manifest_path = output_dir / f"{basename}.manifest.json"

    json_bytes = (json.dumps(register, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    md_bytes = render_register_markdown(register).encode("utf-8")

    json_path.write_bytes(json_bytes)
    md_path.write_bytes(md_bytes)

    manifest = {
        "schemaVersion": SCHEMA_VERSION,
        "generatedAt": register["generatedAt"],
        "sourceRunId": register["sourceRunId"],
        "sourceReceiptSha256": register["sourceReceiptSha256"],
        "mappedQuestions": register["mappedQuestions"],
        "counts": register["counts"],
        "files": [
            {
                "path": json_path.name,
                "sha256": sha256_bytes(json_bytes),
                "bytes": len(json_bytes),
            },
            {
                "path": md_path.name,
                "sha256": sha256_bytes(md_bytes),
                "bytes": len(md_bytes),
            },
        ],
        "boundaries": {
            "providerCalls": 0,
            "llmCalls": 0,
            "cloudWrites": 0,
            "automaticPromotions": 0,
            "rawSourceBodiesPersisted": 0,
            "rawSourceCopiedToOutput": False,
        },
    }
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return manifest


def verify_manifest(manifest_path: Path) -> dict[str, Any]:
    """Verify manifest entries with path containment, symlink, hash, and byte-size checks."""
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    base_dir = manifest_path.parent
    errors: list[str] = []
    checked: list[dict[str, Any]] = []

    if base_dir.is_symlink():
        errors.append("SYMLINK_BASE: manifest directory must not be a symlink")
        return {"valid": False, "checkedFiles": checked, "errors": errors}
    root = base_dir.resolve()
    for record in manifest.get("files", []):
        relative_text = str(record.get("path", ""))
        relative = Path(relative_text)
        windows_relative = PureWindowsPath(relative_text)
        if (
            not relative_text
            or relative.is_absolute()
            or windows_relative.is_absolute()
            or bool(windows_relative.drive or windows_relative.root)
            or "\\" in relative_text
            or ".." in relative.parts
            or ".." in windows_relative.parts
        ):
            errors.append(f"UNSAFE_PATH: {relative_text}")
            checked.append({"path": relative_text, "ok": False, "reason": "UNSAFE_PATH"})
            continue
        target = base_dir / relative
        current = base_dir
        symlink_found = False
        for part in relative.parts:
            current = current / part
            if current.is_symlink():
                symlink_found = True
                break
        if symlink_found:
            errors.append(f"SYMLINK_PATH: {relative_text}")
            checked.append({"path": relative_text, "ok": False, "reason": "SYMLINK"})
            continue
        resolved = target.resolve()
        if not resolved.is_relative_to(root):
            errors.append(f"UNSAFE_PATH: {relative_text}")
            checked.append({"path": relative_text, "ok": False, "reason": "OUTSIDE_ROOT"})
            continue
        target = resolved
        if not target.is_file():
            errors.append(f"MISSING_FILE: {record['path']}")
            checked.append({"path": record["path"], "ok": False, "reason": "MISSING"})
            continue
        actual_sha = sha256_file(target)
        actual_bytes = target.stat().st_size
        ok = actual_sha == record["sha256"] and actual_bytes == record["bytes"]
        if not ok:
            errors.append(
                f"HASH_OR_SIZE_MISMATCH: {record['path']} "
                f"(expected {record['sha256']}/{record['bytes']}, got {actual_sha}/{actual_bytes})"
            )
        checked.append({"path": record["path"], "ok": ok, "actualSha256": actual_sha, "actualBytes": actual_bytes})

    return {
        "valid": len(errors) == 0,
        "checkedFiles": checked,
        "errors": errors,
    }
