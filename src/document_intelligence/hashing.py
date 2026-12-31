"""SHA-256 hashing, canonical JSON serialization, and revision-locking helpers."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


def canonical_json_bytes(payload: Any) -> bytes:
    """Serialize data deterministically to UTF-8 JSON bytes."""
    return json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    """Return the lowercase hexadecimal SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    """Return the lowercase hexadecimal SHA-256 digest of UTF-8 text."""
    return sha256_bytes(text.encode("utf-8"))


def sha256_file(path: Path) -> str:
    """Return the lowercase hexadecimal SHA-256 digest of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def compute_receipt_sha256(receipt: dict[str, Any]) -> str:
    """Compute the canonical SHA-256 hash of a receipt without its hash field."""
    body = {key: value for key, value in receipt.items() if key != "receiptSha256"}
    return sha256_bytes(canonical_json_bytes(body))


def verify_source_revision_lock(
    expected_sha256: str,
    file_path: Path,
) -> dict[str, Any]:
    """Check whether a source file on disk still matches its recorded SHA-256."""
    if not file_path.is_file():
        return {
            "locked": False,
            "reason": "SOURCE_MISSING",
            "expectedSha256": expected_sha256,
            "actualSha256": None,
            "path": file_path.as_posix(),
        }
    actual = sha256_file(file_path)
    if actual != expected_sha256:
        return {
            "locked": False,
            "reason": "REVISION_DRIFT",
            "expectedSha256": expected_sha256,
            "actualSha256": actual,
            "path": file_path.as_posix(),
        }
    return {
        "locked": True,
        "reason": "MATCH",
        "expectedSha256": expected_sha256,
        "actualSha256": actual,
        "path": file_path.as_posix(),
    }
