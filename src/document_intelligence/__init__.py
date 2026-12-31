"""Deterministic, local-first document intelligence engine."""

from ._version import SCHEMA_VERSION, __version__
from .hashing import (
    canonical_json_bytes,
    compute_receipt_sha256,
    sha256_bytes,
    sha256_file,
    sha256_text,
    verify_source_revision_lock,
)
from .intake import run_intake, verify_receipt
from .planner import SENSITIVITY_LEVELS, build_intake_plan
from .register import (
    CLASSIFICATIONS,
    build_answer_register,
    render_register_markdown,
    verify_manifest,
)

__all__ = [
    "CLASSIFICATIONS",
    "SCHEMA_VERSION",
    "SENSITIVITY_LEVELS",
    "__version__",
    "build_answer_register",
    "build_intake_plan",
    "canonical_json_bytes",
    "compute_receipt_sha256",
    "render_register_markdown",
    "run_intake",
    "sha256_bytes",
    "sha256_file",
    "sha256_text",
    "verify_manifest",
    "verify_receipt",
    "verify_source_revision_lock",
]
