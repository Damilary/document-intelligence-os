"""Deterministic local document intake, redaction, contradiction detection, and receipts."""

from __future__ import annotations

import datetime as dt
import re
from pathlib import Path
from typing import Any

from .hashing import compute_receipt_sha256, sha256_file, sha256_text, verify_source_revision_lock

SCHEMA_VERSION = "1.0.0"
SUPPORTED_EXTENSIONS: frozenset[str] = frozenset({".md", ".txt", ".markdown"})

# Patterns that identify secret-like lines so they are never persisted as candidates.
SECRET_LINE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b[A-Za-z0-9_]*(?:api[_-]?key|access[_-]?token|auth[_-]?token|secret[_-]?key|password|passwd|private[_-]?key)\s*[:=]\s*\S+", re.I),
    re.compile(r"\bBEGIN\s+(?:RSA|OPENSSH|EC|PGP)\s+PRIVATE\s+KEY\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{16,}\b"),
)

DECISION_PATTERN = re.compile(r"^\s*(?:[-*]\s*)?(?:DECISION|Decision)\s*:\s*(.+)$")
COMMITMENT_PATTERN = re.compile(r"^\s*(?:[-*]\s*)?(?:ACTION|Action|TODO|COMMITMENT|Commitment)\s*:\s*(.+)$")
KEY_VALUE_PATTERN = re.compile(r"^\s*(?:[-*]\s*)?([A-Za-z][A-Za-z0-9 _\-]{2,40})\s*:\s*([^#\n]{1,120})$")
POLARITY_PATTERN = re.compile(
    r"^\s*(?:[-*]\s*)?([A-Za-z][A-Za-z0-9 _\-]{2,45}?)\s+(is\s+not|is|are\s+not|are)\s+(active|enabled|live|approved|paused|disabled|deprecated|retired)\b",
    re.I,
)

OPPOSITE_STATES: dict[str, str] = {
    "active": "paused",
    "paused": "active",
    "enabled": "disabled",
    "disabled": "enabled",
    "live": "retired",
    "retired": "live",
    "approved": "deprecated",
    "deprecated": "approved",
}

DESTINATION_BY_TYPE: dict[str, str] = {
    "question": "question-register",
    "decision": "decision-register",
    "commitment": "action-queue",
}


def _utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _normalize_statement(text: str) -> str:
    collapsed = re.sub(r"\s+", " ", text.strip())
    return collapsed.lower()


def _is_secret_like(line: str) -> bool:
    return any(pattern.search(line) for pattern in SECRET_LINE_PATTERNS)


def _strip_markdown_prefix(line: str) -> str:
    cleaned = re.sub(r"^\s*(?:[-*+]\s+|\d+[.)]\s+|#{1,6}\s+|>\s*)", "", line)
    return cleaned.strip()


def _extract_candidates_from_lines(
    lines: list[str],
    source_id: str,
    source_sha256: str,
) -> tuple[list[dict[str, Any]], int, list[dict[str, Any]]]:
    candidates: list[dict[str, Any]] = []
    secret_lines = 0
    assertions: list[dict[str, Any]] = []

    for index, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue

        if _is_secret_like(stripped):
            secret_lines += 1
            continue

        clean = _strip_markdown_prefix(stripped)
        if not clean:
            continue

        candidate_type: str | None = None
        extraction_rule: str | None = None
        statement = clean

        decision_match = DECISION_PATTERN.match(stripped)
        commitment_match = COMMITMENT_PATTERN.match(stripped)
        if decision_match:
            candidate_type = "decision"
            extraction_rule = "explicit-decision-prefix"
            statement = decision_match.group(1).strip()
        elif commitment_match:
            candidate_type = "commitment"
            extraction_rule = "explicit-action-prefix"
            statement = commitment_match.group(1).strip()
        elif clean.endswith("?") and len(clean) >= 8:
            candidate_type = "question"
            extraction_rule = "terminal-question-mark"
            statement = clean

        if candidate_type and extraction_rule:
            normalized = _normalize_statement(statement)
            candidate_hash = sha256_text(
                f"{source_id}|{source_sha256}|{index}|{index}|{candidate_type}|{normalized}"
            )
            candidates.append(
                {
                    "candidateId": f"cand_{candidate_hash[:16]}",
                    "type": candidate_type,
                    "statement": statement,
                    "normalizedStatement": normalized,
                    "confidence": "explicit",
                    "reviewState": "candidate",
                    "sourceId": source_id,
                    "sourceRevisionSha256": source_sha256,
                    "lineStart": index,
                    "lineEnd": index,
                    "extractionRule": extraction_rule,
                    "candidateSha256": candidate_hash,
                }
            )

        polarity_match = POLARITY_PATTERN.match(clean)
        if polarity_match:
            subject = _normalize_statement(polarity_match.group(1))
            verb = _normalize_statement(polarity_match.group(2))
            state = _normalize_statement(polarity_match.group(3))
            negated = "not" in verb
            effective_state = OPPOSITE_STATES.get(state, state) if negated else state
            assertions.append(
                {
                    "kind": "polarity",
                    "subject": subject,
                    "value": effective_state,
                    "statement": clean,
                    "sourceId": source_id,
                    "line": index,
                }
            )
        else:
            kv_match = KEY_VALUE_PATTERN.match(clean)
            if kv_match:
                key = _normalize_statement(kv_match.group(1))
                val = _normalize_statement(kv_match.group(2))
                if key not in {"decision", "action", "todo", "commitment", "note", "http", "https"}:
                    assertions.append(
                        {
                            "kind": "key-value",
                            "subject": key,
                            "value": val,
                            "statement": clean,
                            "sourceId": source_id,
                            "line": index,
                        }
                    )

    return candidates, secret_lines, assertions


def _detect_contradictions(assertions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_subject: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for item in assertions:
        key = (item["kind"], item["subject"])
        by_subject.setdefault(key, []).append(item)

    contradictions: list[dict[str, Any]] = []
    for (kind, subject), items in sorted(by_subject.items()):
        distinct_values = sorted({item["value"] for item in items})
        if len(distinct_values) <= 1:
            continue

        if kind == "polarity":
            # Flag opposing lifecycle states on the same subject.
            first = items[0]
            for other in items[1:]:
                if other["value"] != first["value"] and (
                    OPPOSITE_STATES.get(first["value"]) == other["value"]
                    or other["value"] != first["value"]
                ):
                    cid = sha256_text(
                        f"polarity|{subject}|{first['sourceId']}:{first['line']}|{other['sourceId']}:{other['line']}"
                    )[:16]
                    contradictions.append(
                        {
                            "contradictionId": f"ctr_{cid}",
                            "subject": subject,
                            "kind": "polarity-conflict",
                            "values": [first["value"], other["value"]],
                            "evidence": [
                                {"sourceId": first["sourceId"], "line": first["line"], "statement": first["statement"]},
                                {"sourceId": other["sourceId"], "line": other["line"], "statement": other["statement"]},
                            ],
                            "reviewState": "conflict-review-required",
                        }
                    )
                    break
        elif kind == "key-value":
            first = items[0]
            for other in items[1:]:
                if other["value"] != first["value"]:
                    cid = sha256_text(
                        f"kv|{subject}|{first['sourceId']}:{first['line']}|{other['sourceId']}:{other['line']}"
                    )[:16]
                    contradictions.append(
                        {
                            "contradictionId": f"ctr_{cid}",
                            "subject": subject,
                            "kind": "value-conflict",
                            "values": [first["value"], other["value"]],
                            "evidence": [
                                {"sourceId": first["sourceId"], "line": first["line"], "statement": first["statement"]},
                                {"sourceId": other["sourceId"], "line": other["line"], "statement": other["statement"]},
                            ],
                            "reviewState": "conflict-review-required",
                        }
                    )
                    break

    return contradictions


def run_intake(
    source_dir: Path,
    *,
    mode: str = "local-read-only",
    stale_after_days: int = 180,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Run deterministic intake over a local directory and return a signed receipt.

    Raw source bodies are never persisted into the receipt. Secret-like lines are
    counted and excluded. Automatic promotion is always zero.
    """
    root = source_dir.resolve()
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"Source directory does not exist: {root}")

    reference_time = now or dt.datetime.now(dt.timezone.utc)
    if reference_time.tzinfo is None:
        reference_time = reference_time.replace(tzinfo=dt.timezone.utc)
    created_at = reference_time.isoformat(timespec="milliseconds").replace("+00:00", "Z")

    sources: list[dict[str, Any]] = []
    unsupported_files: list[str] = []
    raw_candidates: list[dict[str, Any]] = []
    all_assertions: list[dict[str, Any]] = []
    secret_like_total = 0

    all_files = sorted(
        (path for path in root.rglob("*") if path.is_file()),
        key=lambda item: item.relative_to(root).as_posix(),
    )

    for file_path in all_files:
        rel_posix = file_path.relative_to(root).as_posix()
        suffix = file_path.suffix.lower()
        if suffix not in SUPPORTED_EXTENSIONS:
            unsupported_files.append(rel_posix)
            continue

        content_sha = sha256_file(file_path)
        source_id = f"src_{sha256_text(rel_posix)[:12]}"
        stat = file_path.stat()
        modified_dt = dt.datetime.fromtimestamp(stat.st_mtime, tz=dt.timezone.utc)
        age_days = (reference_time - modified_dt).total_seconds() / 86400.0
        sources.append(
            {
                "sourceId": source_id,
                "sourceLabel": rel_posix,
                "sourceKind": "markdown" if suffix in {".md", ".markdown"} else "text",
                "contentSha256": content_sha,
                "bytes": stat.st_size,
                "modifiedAt": modified_dt.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                "stale": age_days > stale_after_days,
                "ingestedAt": created_at,
            }
        )

        text = file_path.read_text(encoding="utf-8", errors="replace")
        extracted, secret_count, assertions = _extract_candidates_from_lines(
            text.splitlines(),
            source_id,
            content_sha,
        )
        secret_like_total += secret_count
        raw_candidates.extend(extracted)
        all_assertions.extend(assertions)

    # Deduplicate by (type, normalizedStatement), keeping the first occurrence deterministically.
    seen_keys: set[tuple[str, str]] = set()
    candidates: list[dict[str, Any]] = []
    duplicates_suppressed = 0
    for cand in raw_candidates:
        dedupe_key = (cand["type"], cand["normalizedStatement"])
        if dedupe_key in seen_keys:
            duplicates_suppressed += 1
            continue
        seen_keys.add(dedupe_key)
        candidates.append(cand)

    contradictions = _detect_contradictions(all_assertions)

    promotion_queue: list[dict[str, Any]] = []
    for cand in candidates:
        promo_id = f"promo_{sha256_text(cand['candidateId'])[:16]}"
        promotion_queue.append(
            {
                "promotionId": promo_id,
                "candidateId": cand["candidateId"],
                "destinationClass": DESTINATION_BY_TYPE.get(cand["type"], "review-register"),
                "requestedState": "review-required",
                "authorityEffect": "none",
                "requiresOwnerApproval": True,
                "reason": f"Extracted {cand['type']} candidate awaiting explicit owner review.",
            }
        )

    run_seed = "|".join(f"{src['sourceId']}:{src['contentSha256']}" for src in sources)
    run_id = f"run_{sha256_text(run_seed or root.name)[:24]}"

    receipt: dict[str, Any] = {
        "schemaVersion": SCHEMA_VERSION,
        "runId": run_id,
        "mode": mode,
        "createdAt": created_at,
        "sources": sources,
        "candidates": candidates,
        "duplicatesSuppressed": duplicates_suppressed,
        "contradictions": contradictions,
        "promotionQueue": promotion_queue,
        "secretLikeLinesExcluded": secret_like_total,
        "unsupportedFiles": unsupported_files,
        "boundaries": {
            "providerCalls": 0,
            "llmCalls": 0,
            "cloudWrites": 0,
            "automaticPromotions": 0,
            "rawSourceBodiesPersisted": 0,
        },
    }
    receipt["receiptSha256"] = compute_receipt_sha256(receipt)
    return receipt


def verify_receipt(
    receipt: dict[str, Any],
    source_dir: Path | None = None,
) -> dict[str, Any]:
    """Verify a receipt's canonical SHA-256 integrity and optional source revision locks."""
    errors: list[str] = []
    recorded_hash = receipt.get("receiptSha256")
    computed_hash = compute_receipt_sha256(receipt)
    if recorded_hash != computed_hash:
        errors.append(
            f"RECEIPT_HASH_MISMATCH: expected {recorded_hash}, computed {computed_hash}"
        )

    boundaries = receipt.get("boundaries", {})
    for key in ("providerCalls", "llmCalls", "cloudWrites", "automaticPromotions", "rawSourceBodiesPersisted"):
        if boundaries.get(key) != 0:
            errors.append(f"BOUNDARY_VIOLATION: {key}={boundaries.get(key)} (must be 0)")

    lock_checks: list[dict[str, Any]] = []
    if source_dir is not None:
        root = source_dir.resolve()
        for source in receipt.get("sources", []):
            result = verify_source_revision_lock(
                source["contentSha256"],
                root / source["sourceLabel"],
            )
            lock_checks.append(result)
            if not result["locked"]:
                errors.append(f"SOURCE_LOCK_FAILED ({result['reason']}): {source['sourceLabel']}")

    return {
        "valid": len(errors) == 0,
        "receiptSha256": computed_hash,
        "sourceLocks": lock_checks,
        "errors": errors,
    }
