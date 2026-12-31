# Fictional Founder Pack: Harborline Studio

Everything inside this folder is invented for demonstration and automated testing.
Harborline Studio is a fictional marine-acoustic startup monitoring coastal tides.

## What this fixture demonstrates

- Deterministic extraction of `question`, `decision`, and `commitment` candidates.
- Exact duplicate suppression across multiple Markdown files.
- Secret-like line counting and exclusion without persisting the line value.
- Narrow contradiction detection across files (`telemetry relay` polarity conflict and `pilot budget` value conflict).
- Complete question-to-answer register locking using `VERIFIED_CURRENT`, `STRONG_INFERENCE`, `OWNER_ONLY_UNKNOWN`, and `RESEARCH_REQUIRED`.

## Run it locally

```bash
doc-intel plan --request examples/fictional-founder-pack/intake-request.json --source-root examples/fictional-founder-pack
doc-intel intake --source examples/fictional-founder-pack/corpus --output /tmp/harborline.receipt.json
doc-intel verify-receipt --receipt /tmp/harborline.receipt.json --source examples/fictional-founder-pack/corpus
doc-intel build-register \
  --receipt /tmp/harborline.receipt.json \
  --answers examples/fictional-founder-pack/answers.json \
  --evidence examples/fictional-founder-pack/evidence.json \
  --output-dir /tmp/harborline-register \
  --title "Harborline Studio Demo Answer Register"
doc-intel verify-manifest --manifest /tmp/harborline-register/answer-register.manifest.json
```
