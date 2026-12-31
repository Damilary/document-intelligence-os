"""Deterministic local document intake, redaction, contradiction detection, and receipts."""

from __future__ import annotations

import datetime as dt
import re
from pathlib import Path, PureWindowsPath
from typing import Any

from ._version import SCHEMA_VERSION
from .hashing import (
    compute_receipt_sha256,
    sha256_bytes,
    sha256_text,
    verify_source_revision_lock,
)

SUPPORTED_EXTENSIONS: frozenset[str] = frozenset({".md", ".txt", ".markdown"})

# Secret-like lines are excluded before any value or statement enters an artifact.
PEM_BEGIN_PATTERN = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", re.IGNORECASE)
PEM_END_PATTERN = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY-----", re.IGNORECASE)
SECRET_LINE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b[A-Za-z0-9_.-]*(?:api[_-]?key|access[_-]?token|auth[_-]?token|"
        r"secret[_-]?key|client[_-]?secret|webhook[_-]?secret|password|passwd|"
        r"private[_-]?key|credential(?:s|[_-]?(?:id|key|token|secret|password))?|"
        r"dsn|database[_-]?url|db[_-]?(?:url|dsn|uri|connection(?:[_-]?string)?)|"
        r"connection[_-]?(?:string|uri))\s*[:=]\s*[\"']?\S+",
        re.IGNORECASE,
    ),
    re.compile(r"^\s*(?:token|secret|client_secret|webhook_secret)\s*[:=]\s*\S+", re.IGNORECASE),
    re.compile(r"[:=]\s*(?:secret|token|password|passwd|credential)[_-]?[A-Za-z0-9_-]{4,}\b", re.IGNORECASE),
    re.compile(r"^\s*[A-Z][A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|CREDENTIALS?)\s*[:=]\s*\S+", re.IGNORECASE),
    re.compile(r"\b" + "sk" + r"-(?:proj-)?[A-Za-z0-9_-]{6,}\b"),
    re.compile(r"\b" + "ghp" + r"_[A-Za-z0-9]{12,}\b"),
    re.compile(r"\b" + "github_pat" + r"_[A-Za-z0-9_]{12,}\b"),
    re.compile(r"\b" + "A" + "KIA" + r"[0-9A-Z]{16}\b"),
    re.compile(r"\b" + "A" + "Iza" + r"[0-9A-Za-z_-]{20,}\b"),
    re.compile(r"\b" + "xoxb" + r"-[A-Za-z0-9-]{8,}\b"),
    re.compile(r"\b" + "xoxp" + r"-[A-Za-z0-9-]{8,}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{16,}\b", re.IGNORECASE),
)

DECISION_PATTERN = re.compile(
    r"^\s*(?:[-*]\s*)?(?:\*\*)?DECISION(?:\*\*)?\s*:\s*(?:\*\*)?\s*(.+)$",
    re.IGNORECASE,
)
COMMITMENT_PATTERN = re.compile(
    r"^\s*(?:[-*]\s*)?(?:\*\*)?(?:ACTION|TODO|COMMITMENT)(?:\*\*)?\s*:\s*(?:\*\*)?\s*(.+)$",
    re.IGNORECASE,
)
KEY_VALUE_PATTERN = re.compile(r"^\s*(?:[-*]\s*)?([A-Za-z][A-Za-z0-9 _\-]{2,40})\s*:\s*([^#\n]{1,120})$")
POLARITY_PATTERN = re.compile(
    r"^\s*(?:[-*]\s*)?([A-Za-z][A-Za-z0-9 _\-]{2,45}?)\s+(is\s+not|is|are\s+not|are)\s+(active|enabled|live|approved|paused|disabled|deprecated|retired)\b",
    re.IGNORECASE,
)

HEADER_STOPLIST: frozenset[str] = frozenset({
    "decision", "action", "todo", "commitment", "note", "http", "https",
    "date", "author", "owner", "status", "updated", "purpose", "created",
    "modified", "version", "title", "source", "project", "document id",
    "document name", "last updated", "last modified",
})

# Explicit negation is preserved as a separate polarity value.
OPPOSITE_STATES: dict[str, str] = {
    "active": "paused",
    "paused": "active",
    "enabled": "disabled",
    "disabled": "enabled",
    "live": "retired",
    "retired": "live",
    "approved": "deprecated",
    "deprecated": "approved",
    "not:active": "active",
    "not:enabled": "enabled",
    "not:live": "live",
    "not:approved": "approved",
    "not:paused": "paused",
    "not:disabled": "disabled",
    "not:deprecated": "deprecated",
    "not:retired": "retired",
}

DESTINATION_BY_TYPE: dict[str, str] = {
    "question": "question-register",
    "decision": "decision-register",
    "commitment": "action-queue",
}


def _utc_now_iso() -> str:
    return dt.datetime.now(dt.UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _normalize_statement(text: str) -> str:
    return re.sub(r"\s+", " ", text.strip()).lower()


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
    inside_private_key = False

    for index, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue

        if inside_private_key:
            secret_lines += 1
            if PEM_END_PATTERN.search(stripped):
                inside_private_key = False
            continue

        if PEM_BEGIN_PATTERN.search(stripped):
            secret_lines += 1
            inside_private_key = not bool(PEM_END_PATTERN.search(stripped))
            continue

        if _is_secret_like(stripped):
            secret_lines += 1
            continue

        clean = _strip_markdown_prefix(stripped)
        if not clean:
            continue
        if _is_secret_like(clean):
            secret_lines += 1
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
            if _is_secret_like(statement) or _is_secret_like(clean):
                secret_lines += 1
                continue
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
            effective_state = f"not:{state}" if "not" in verb else state
            if not _is_secret_like(effective_state) and not _is_secret_like(clean):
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
                value = _normalize_statement(kv_match.group(2))
                if key not in HEADER_STOPLIST and not _is_secret_like(value) and not _is_secret_like(clean):
                    assertions.append(
                        {
                            "kind": "key-value",
                            "subject": key,
                            "value": value,
                            "statement": clean,
                            "sourceId": source_id,
                            "line": index,
                        }
                    )

    return candidates, secret_lines, assertions


def _detect_contradictions(assertions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Compare safe assertions and retain every conflict found against the first source."""
    by_subject: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for item in assertions:
        value = str(item.get("value", ""))
        statement = str(item.get("statement", ""))
        if _is_secret_like(value) or _is_secret_like(statement):
            continue
        key = (item["kind"], item["subject"])
        by_subject.setdefault(key, []).append(item)

    contradictions: list[dict[str, Any]] = []
    for (kind, subject), items in sorted(by_subject.items()):
        if len({item["value"] for item in items}) <= 1:
            continue

        first = items[0]
        for other in items[1:]:
            if kind == "polarity":
                left = str(first["value"])
                right = str(other["value"])
                are_opposites = (
                    OPPOSITE_STATES.get(left) == right
                    or OPPOSITE_STATES.get(right) == left
                )
                if not are_opposites:
                    continue
                contradiction_kind = "polarity-conflict"
                identity_prefix = "polarity"
            elif kind == "key-value":
                if other["value"] == first["value"]:
                    continue
                left = str(first["value"])
                right = str(other["value"])
                contradiction_kind = "value-conflict"
                identity_prefix = "kv"
            else:
                continue

            if _is_secret_like(left) or _is_secret_like(right):
                continue
            if _is_secret_like(str(first["statement"])) or _is_secret_like(str(other["statement"])):
                continue

            cid = sha256_text(
                f"{identity_prefix}|{subject}|{first['sourceId']}:{first['line']}|{other['sourceId']}:{other['line']}"
            )[:16]
            contradictions.append(
                {
                    "contradictionId": f"ctr_{cid}",
                    "subject": subject,
                    "kind": contradiction_kind,
                    "values": [left, right],
                    "evidence": [
                        {
                            "sourceId": first["sourceId"],
                            "line": first["line"],
                            "statement": first["statement"],
                        },
                        {
                            "sourceId": other["sourceId"],
                            "line": other["line"],
                            "statement": other["statement"],
                        },
                    ],
                    "reviewState": "conflict-review-required",
                }
            )

    return contradictions


def run_intake(
    source_dir: Path,
    *,
    mode: str = "local-read-only",
    stale_after_days: int = 180,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Read local files and return a receipt with an unkeyed integrity digest.

    Source hashes cover the original raw bytes. Decoded splitlines are used only
    for extraction and line numbering. Raw source bodies are never persisted.
    """
    if source_dir.is_symlink():
        raise ValueError("Source directory must not be a symlink.")
    root = source_dir.resolve()
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"Source directory does not exist: {root}")

    reference_time = now or dt.datetime.now(dt.UTC)
    if reference_time.tzinfo is None:
        reference_time = reference_time.replace(tzinfo=dt.UTC)
    reference_time = reference_time.astimezone(dt.UTC)
    created_at = reference_time.isoformat(timespec="milliseconds").replace("+00:00", "Z")

    sources: list[dict[str, Any]] = []
    unsupported_files: list[str] = []
    decode_replacement_files: list[str] = []
    raw_candidates: list[dict[str, Any]] = []
    all_assertions: list[dict[str, Any]] = []
    secret_like_total = 0

    all_files: list[Path] = []
    for entry in sorted(root.rglob("*"), key=lambda item: item.relative_to(root).as_posix()):
        if entry.is_symlink():
            raise ValueError(f"Symlinks are not allowed in the intake corpus: {entry.relative_to(root).as_posix()}")
        resolved_entry = entry.resolve()
        if not resolved_entry.is_relative_to(root):
            raise ValueError(f"Corpus path resolves outside source root: {entry}")
        if entry.is_file():
            all_files.append(entry)

    for file_path in all_files:
        relative_label = file_path.relative_to(root).as_posix()
        suffix = file_path.suffix.lower()
        if suffix not in SUPPORTED_EXTENSIONS:
            unsupported_files.append(relative_label)
            continue

        raw_bytes = file_path.read_bytes()
        content_sha = sha256_bytes(raw_bytes)
        try:
            text = raw_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            text = raw_bytes.decode("utf-8", errors="replace")
            decode_replacement_files.append(relative_label)

        stat = file_path.stat()
        modified_dt = dt.datetime.fromtimestamp(stat.st_mtime, tz=dt.UTC)
        age_days = (reference_time - modified_dt).total_seconds() / 86400.0
        source_id = f"src_{sha256_text(relative_label)[:12]}"
        sources.append(
            {
                "sourceId": source_id,
                "sourceLabel": relative_label,
                "sourceKind": "markdown" if suffix in {".md", ".markdown"} else "text",
                "contentSha256": content_sha,
                "bytes": len(raw_bytes),
                "modifiedAt": modified_dt.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                "stale": age_days > stale_after_days,
                "ingestedAt": created_at,
            }
        )

        extracted, secret_count, assertions = _extract_candidates_from_lines(
            text.splitlines(),
            source_id,
            content_sha,
        )
        secret_like_total += secret_count
        raw_candidates.extend(extracted)
        all_assertions.extend(assertions)

    # Keep the first deterministic candidate and retain provenance for copies.
    candidates: list[dict[str, Any]] = []
    seen_candidates: dict[tuple[str, str], dict[str, Any]] = {}
    duplicates_suppressed = 0
    for candidate in raw_candidates:
        dedupe_key = (candidate["type"], candidate["normalizedStatement"])
        existing = seen_candidates.get(dedupe_key)
        if existing is not None:
            duplicates_suppressed += 1
            if candidate["sourceId"] != existing["sourceId"]:
                existing.setdefault("alsoSeenIn", []).append(
                    {
                        "sourceId": candidate["sourceId"],
                        "sourceRevisionSha256": candidate["sourceRevisionSha256"],
                        "lineStart": candidate["lineStart"],
                        "lineEnd": candidate["lineEnd"],
                    }
                )
            continue
        seen_candidates[dedupe_key] = candidate
        candidates.append(candidate)

    contradictions = _detect_contradictions(all_assertions)

    promotion_queue: list[dict[str, Any]] = []
    for candidate in candidates:
        promotion_id = f"promo_{sha256_text(candidate['candidateId'])[:16]}"
        promotion_queue.append(
            {
                "promotionId": promotion_id,
                "candidateId": candidate["candidateId"],
                "destinationClass": DESTINATION_BY_TYPE[candidate["type"]],
                "requestedState": "review-required",
                "authorityEffect": "none",
                "requiresOwnerApproval": True,
                "reason": f"Extracted {candidate['type']} candidate awaiting explicit owner review.",
            }
        )

    run_seed = "|".join(
        f"{source['sourceId']}:{source['contentSha256']}" for source in sources
    )
    if not run_seed:
        run_seed = f"empty:{root.as_posix()}"
    run_id = f"run_{sha256_text(run_seed)[:24]}"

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
        "decodeReplacementFiles": decode_replacement_files,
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


def _resolve_receipt_source(root: Path, source_label: str) -> Path:
    """Resolve a receipt label inside root and reject traversal and symlinks."""
    relative = Path(source_label)
    windows_relative = PureWindowsPath(source_label)
    if (
        not source_label
        or "\\" in source_label
        or relative.is_absolute()
        or windows_relative.is_absolute()
        or bool(windows_relative.drive or windows_relative.root)
        or ".." in relative.parts
        or ".." in windows_relative.parts
    ):
        raise ValueError("sourceLabel must be a safe relative POSIX path.")

    candidate = root
    for part in relative.parts:
        candidate = candidate / part
        if candidate.is_symlink():
            raise ValueError(f"Symlinks are not allowed in receipt sourceLabel: {source_label}")

    resolved = candidate.resolve()
    if not resolved.is_relative_to(root):
        raise ValueError(f"receipt sourceLabel resolves outside root: {source_label}")
    return resolved


def verify_receipt(
    receipt: dict[str, Any],
    source_dir: Path | None = None,
) -> dict[str, Any]:
    """Verify the unkeyed receipt digest, zero-value boundaries, and optional source locks."""
    errors: list[str] = []
    recorded_hash = receipt.get("receiptSha256")
    computed_hash = compute_receipt_sha256(receipt)
    if recorded_hash != computed_hash:
        errors.append(
            f"RECEIPT_HASH_MISMATCH: expected {recorded_hash}, computed {computed_hash}"
        )

    boundaries = receipt.get("boundaries", {})
    for key in (
        "providerCalls",
        "llmCalls",
        "cloudWrites",
        "automaticPromotions",
        "rawSourceBodiesPersisted",
    ):
        if boundaries.get(key) != 0:
            errors.append(f"BOUNDARY_VIOLATION: {key}={boundaries.get(key)} (must be 0)")

    lock_checks: list[dict[str, Any]] = []
    if source_dir is not None:
        if source_dir.is_symlink():
            errors.append("SOURCE_ROOT_SYMLINK: source root must not be a symlink")
        root = source_dir.resolve()
        if not root.exists() or not root.is_dir():
            errors.append("SOURCE_ROOT_MISSING: source root does not exist or is not a directory")
        else:
            for source in receipt.get("sources", []):
                source_label = str(source.get("sourceLabel", ""))
                try:
                    source_path = _resolve_receipt_source(root, source_label)
                except ValueError as exc:
                    errors.append(f"SOURCE_PATH_INVALID: {exc}")
                    continue
                result = verify_source_revision_lock(source["contentSha256"], source_path)
                lock_checks.append(result)
                if not result["locked"]:
                    errors.append(f"SOURCE_LOCK_FAILED ({result['reason']}): {source_label}")

    return {
        "valid": len(errors) == 0,
        "receiptSha256": computed_hash,
        "sourceLocks": lock_checks,
        "errors": errors,
    }
