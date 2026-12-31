"""Sensitivity-aware intake request routing and fail-closed plan generation."""

from __future__ import annotations

import datetime as dt
from pathlib import Path
from typing import Any

from .hashing import sha256_file

SCHEMA_VERSION = "1.0.0"
SENSITIVITY_LEVELS: tuple[str, ...] = ("public", "internal", "confidential", "restricted")
SOURCE_KINDS: tuple[str, ...] = ("document", "directory", "notes", "export")
TARGET_BRAINS: tuple[str, ...] = ("enterprise", "workspace", "personal", "quarantine")
ALLOWED_OPERATIONS: tuple[str, ...] = ("classify", "route", "review")

BASE_REQUIRED_GATES: list[str] = [
    "classify-sensitivity",
    "preserve-source-hash",
    "record-provenance",
    "review-before-promotion",
    "write-receipt",
]


def _utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def build_intake_plan(
    request: dict[str, Any],
    source_root: Path | None = None,
    observed_at: str | None = None,
) -> dict[str, Any]:
    """Build a deterministic, fail-closed intake plan from an intake request.

    No source files are modified, no external services are called, and
    automatic promotion is always set to zero.
    """
    required_fields = (
        "intakeId",
        "sourcePath",
        "sourceKind",
        "sensitivity",
        "ownerApproved",
        "intendedUse",
        "targetBrain",
        "requestedOperations",
    )
    missing = [field for field in required_fields if field not in request]
    if missing:
        raise ValueError(f"Intake request missing required fields: {missing}")

    intake_id = str(request["intakeId"]).strip()
    if not intake_id:
        raise ValueError("intakeId must be a non-empty string")

    source_kind = str(request["sourceKind"]).strip().lower()
    if source_kind not in SOURCE_KINDS:
        raise ValueError(f"Invalid sourceKind '{source_kind}'. Allowed: {SOURCE_KINDS}")

    sensitivity = str(request["sensitivity"]).strip().lower()
    if sensitivity not in SENSITIVITY_LEVELS:
        raise ValueError(f"Invalid sensitivity '{sensitivity}'. Allowed: {SENSITIVITY_LEVELS}")

    target_brain = str(request["targetBrain"]).strip().lower()
    if target_brain not in TARGET_BRAINS:
        raise ValueError(f"Invalid targetBrain '{target_brain}'. Allowed: {TARGET_BRAINS}")

    requested_ops = [str(op).strip().lower() for op in request["requestedOperations"]]
    if not requested_ops or any(op not in ALLOWED_OPERATIONS for op in requested_ops):
        raise ValueError(f"Invalid requestedOperations {requested_ops}. Allowed: {ALLOWED_OPERATIONS}")

    owner_approved = bool(request["ownerApproved"])
    source_ref = str(request["sourcePath"]).strip()
    source_path = (source_root / source_ref) if source_root is not None else Path(source_ref)

    hard_stops: list[str] = []
    gates = list(BASE_REQUIRED_GATES)

    if sensitivity in {"confidential", "restricted"}:
        gates.append("enforce-private-storage")
        gates.append("redact-secret-like-lines")

    if sensitivity == "restricted" and target_brain == "enterprise":
        hard_stops.append("RESTRICTED_SOURCE_BLOCKED_FROM_ENTERPRISE_BRAIN")

    if not owner_approved and sensitivity in {"confidential", "restricted"}:
        hard_stops.append("OWNER_APPROVAL_REQUIRED_FOR_SENSITIVE_SOURCE")

    if source_kind == "document":
        if source_path.is_file():
            content_sha = sha256_file(source_path)
            size_bytes = source_path.stat().st_size
        else:
            content_sha = None
            size_bytes = 0
            hard_stops.append("SOURCE_FILE_NOT_FOUND")
    else:
        content_sha = None
        size_bytes = 0
        if not source_path.exists():
            hard_stops.append("SOURCE_PATH_NOT_FOUND")

    repo_promotion_allowed = (
        sensitivity in {"public", "internal"}
        and owner_approved
        and not hard_stops
        and target_brain != "personal"
    )
    state = "blocked" if hard_stops else "routed"

    return {
        "schemaVersion": SCHEMA_VERSION,
        "intakeId": intake_id,
        "state": state,
        "source": {
            "sourcePath": source_ref.replace("\\", "/"),
            "sourceKind": source_kind,
            "sensitivity": sensitivity,
            "sha256": content_sha,
            "bytes": size_bytes,
            "observedAt": observed_at or _utc_now_iso(),
        },
        "route": {
            "targetBrain": "quarantine" if hard_stops else target_brain,
            "adapter": "document-intelligence-os",
            "projectRef": request.get("projectRef"),
            "repositoryPromotionAllowed": repo_promotion_allowed,
        },
        "requiredGates": gates,
        "hardStops": hard_stops,
        "boundaries": {
            "externalCalls": 0,
            "cloudWrites": 0,
            "automaticPromotions": 0,
            "sourceMutations": 0,
        },
    }
