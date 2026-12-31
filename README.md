# document-intelligence-os

Deterministic, local-first document intake, SHA-256 revision locking, contradiction detection, and classified answer-register engine for high-stakes Markdown and plain-text corpora.

Version 0.1.1. Zero LLM calls. Zero cloud writes. Zero automatic knowledge promotions. Zero runtime dependencies (Python 3.11+ standard library only).

## Why I built this

I kept running into the same failure mode whenever I fed long strategy notes, workshop transcripts, or planning docs into an AI assistant. The source files mixed verified facts, rough guesses, outdated numbers, repeated questions, and missing personal inputs inside one giant blob of text. Once an assistant summarized it without provenance, guesses hardened into fake facts, contradictions disappeared silently, and a single stale number could steer weeks of work.

I built `document-intelligence-os` to put a calm, deterministic gate in front of knowledge promotion. Before anything becomes institutional memory, the engine fingerprints every source file with SHA-256, excludes secret-like lines, extracts explicit questions, decisions, and commitments with exact line numbers, flags narrow cross-file contradictions, and forces every question into an explicit classification label:

- `VERIFIED_CURRENT` - backed by inspected current evidence or verifiable local outputs
- `STRONG_INFERENCE` - reasoned synthesis, never treated as a settled fact or authority grant
- `OWNER_ONLY_UNKNOWN` - depends on private owner data or a human decision (requires an explicit gate)
- `RESEARCH_REQUIRED` - depends on a time-sensitive external fact needing primary-source checks

Nothing promotes itself. Every queued item stays in `review-required` with `authorityEffect: "none"` until a human approves it.

## Architecture

```mermaid
flowchart LR
    A["Intake Request JSON"] --> B["planner.py\nSensitivity & Gate Check"]
    B -->|"routed"| C["intake.py\nLocal Corpus Scan"]
    B -->|"blocked"| Q["Quarantine\n(Hard Stop)"]
    C --> D["Secret-Line Filter\n(Count & Exclude)"]
    D --> E["Candidate Extraction\n(Questions / Decisions / Commitments)"]
    E --> F["Deduplication &\nContradiction Detector"]
    F --> G["SHA-256 Locked Receipt\n(zero raw source bodies)"]
    G --> H["register.py\nClassified Q&A Register"]
    H --> I["JSON + Markdown +\nSHA-256 Manifest"]
    I --> J["Human Review Gate\n(automaticPromotions = 0)"]
```

## Features

- **Fail-closed intake planner (`doc-intel plan`)**: Enforces sensitivity rules (`public`, `internal`, `confidential`, `restricted`), owner approval gates for sensitive inputs, and blocks restricted sources from entering shared repositories.
- **Deterministic corpus intake (`doc-intel intake`)**: Scans `.md`, `.markdown`, and `.txt` files in sorted POSIX order, ignores unsupported extensions cleanly, excludes secret-like lines before extraction, deduplicates exact matches, detects polarity conflicts (`is active` vs `is paused`) and key-value conflicts (`Pilot budget: 12000 USD` vs `18500 USD`), and writes a SHA-256-locked receipt with zero raw source bodies stored.
- **Revision-lock verification (`doc-intel verify-receipt`)**: Recomputes the canonical receipt SHA-256, verifies every boundary counter is `0`, and checks live files on disk for `REVISION_DRIFT` or `SOURCE_MISSING`.
- **Classified answer registers (`doc-intel build-register`)**: Maps 100% of extracted question candidates into JSON, Markdown, and a SHA-256 manifest. Fails closed if any question is unanswered, references an unknown evidence ID, mismatches the source revision hash, or marks an item `OWNER_ONLY_UNKNOWN` without an explicit input gate.
- **Draft 2020-12 JSON Schemas**: Formal schemas are packaged at `src/document_intelligence/_schemas/` and mirrored under `schemas/` for repository browsing.

## Quickstart

Install from source:

```bash
python -m pip install -e ".[dev]"
```

Run the included fictional Harborline Studio demo end to end:

```bash
doc-intel plan \
  --request examples/fictional-founder-pack/intake-request.json \
  --source-root examples/fictional-founder-pack

doc-intel intake \
  --source examples/fictional-founder-pack/corpus \
  --output harborline.receipt.json

doc-intel verify-receipt \
  --receipt harborline.receipt.json \
  --source examples/fictional-founder-pack/corpus

doc-intel build-register \
  --receipt harborline.receipt.json \
  --answers examples/fictional-founder-pack/answers.json \
  --evidence examples/fictional-founder-pack/evidence.json \
  --output-dir harborline-register \
  --title "Harborline Studio Demo Answer Register"

doc-intel verify-manifest \
  --manifest harborline-register/answer-register.manifest.json
```

Or use it directly from Python:

```python
from pathlib import Path
from document_intelligence import run_intake, verify_receipt

receipt = run_intake(Path("examples/fictional-founder-pack/corpus"))
report = verify_receipt(receipt, source_dir=Path("examples/fictional-founder-pack/corpus"))
assert report["valid"] is True
```

## Privacy and safety boundaries

This package enforces five zero-value boundary invariants on every receipt:

| Boundary | Required value |
|---|---:|
| `providerCalls` | `0` |
| `llmCalls` | `0` |
| `cloudWrites` | `0` |
| `automaticPromotions` | `0` |
| `rawSourceBodiesPersisted` | `0` |

## Tests and hygiene checks

```bash
DOC_INTEL_TEST_SRC=1 python -m unittest discover -s tests -v
python scripts/check_repo.py
```

## Origin and attribution

Created and maintained by Abdulrahman Damilare Jimoh at [Veloce Creative](https://github.com/veloce-creative).

## License

Licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for attribution details.

## Reproducible intake

Polarity checks only report configured opposite-state pairs. Explicit negation remains literal, so `is not active` and `is paused` are compatible assertions: a paused item is not active.

Pass `--as-of` with an ISO-8601 timestamp (including a timezone) to make repeated intake runs over unchanged input bytes produce the same receipt digest:

```bash
doc-intel intake --source ./corpus --output receipt.json --as-of 2026-12-31T00:00:00Z
```

Source hashes cover exact file bytes, including original line endings. Decoded `splitlines()` values are used only for extraction and source line numbers. The receipt digest is an unkeyed SHA-256 integrity check and must not be described as a digital signature.

The five receipt boundary counters `providerCalls`, `llmCalls`, `cloudWrites`, `automaticPromotions`, and `rawSourceBodiesPersisted` must remain zero.
