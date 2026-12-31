# Changelog

All notable changes to this project will be documented in this file.

The format follows Keep a Changelog and Semantic Versioning.

## [0.1.0] - 2026-12-31

### Added
- Initial public release of `document-intelligence-os`.
- Sensitivity-aware intake planner (`doc-intel plan`) with fail-closed hard stops.
- Deterministic local corpus intake (`doc-intel intake`) supporting `.md`, `.markdown`, and `.txt` files.
- Secret-like line detection and exclusion before candidate persistence.
- Deduplication and narrow cross-file contradiction detection (polarity and key-value conflicts).
- SHA-256 canonical receipt signing and live source revision-lock verification (`doc-intel verify-receipt`).
- Classified question-to-answer register builder (`doc-intel build-register`) enforcing `VERIFIED_CURRENT`, `STRONG_INFERENCE`, `OWNER_ONLY_UNKNOWN`, and `RESEARCH_REQUIRED`.
- Draft 2020-12 JSON Schemas for all core artifacts under `schemas/`.
- Fictional Harborline Studio demonstration pack under `examples/fictional-founder-pack/`.
- Repository hygiene and privacy checker (`scripts/check_repo.py`).
- Cross-OS GitHub Actions CI for Ubuntu (Python 3.11, 3.14) and Windows (Python 3.14).
