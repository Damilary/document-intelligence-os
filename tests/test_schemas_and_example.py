"""Validate schemas and the Harborline Studio fictional fixture."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from document_intelligence import (  # noqa: E402
    build_answer_register,
    build_intake_plan,
    run_intake,
)
from document_intelligence.register import write_register_bundle  # noqa: E402

try:
    import jsonschema
except ImportError:  # pragma: no cover
    jsonschema = None


class TestSchemasAndExample(unittest.TestCase):
    def test_all_schema_files_are_valid_draft_2020_12(self) -> None:
        schema_dir = ROOT / "schemas"
        expected = {
            "intake-request.schema.json",
            "intake-plan.schema.json",
            "receipt.schema.json",
            "answer-register.schema.json",
            "manifest.schema.json",
        }
        found = {p.name for p in schema_dir.glob("*.json")}
        self.assertEqual(found, expected)

        for name in sorted(expected):
            schema = json.loads((schema_dir / name).read_text(encoding="utf-8"))
            self.assertEqual(schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
            if jsonschema is not None:
                jsonschema.Draft202012Validator.check_schema(schema)

    def test_harborline_fixture_validates_against_schemas(self) -> None:
        demo = ROOT / "examples" / "fictional-founder-pack"
        request = json.loads((demo / "intake-request.json").read_text(encoding="utf-8"))
        plan = build_intake_plan(request, source_root=demo)
        receipt = run_intake(demo / "corpus")
        answers = json.loads((demo / "answers.json").read_text(encoding="utf-8"))
        evidence = json.loads((demo / "evidence.json").read_text(encoding="utf-8"))
        register = build_answer_register(receipt, answers, evidence)

        self.assertEqual(receipt["secretLikeLinesExcluded"], 1)
        self.assertEqual(receipt["duplicatesSuppressed"], 1)
        self.assertEqual(len(receipt["contradictions"]), 2)

        with tempfile.TemporaryDirectory() as tmp:
            manifest = write_register_bundle(register, Path(tmp))
            if jsonschema is not None:
                schema_map = {
                    "intake-request.schema.json": request,
                    "intake-plan.schema.json": plan,
                    "receipt.schema.json": receipt,
                    "answer-register.schema.json": register,
                    "manifest.schema.json": manifest,
                }
                for schema_file, instance in schema_map.items():
                    schema = json.loads((ROOT / "schemas" / schema_file).read_text(encoding="utf-8"))
                    jsonschema.validate(instance=instance, schema=schema)


if __name__ == "__main__":
    unittest.main()
