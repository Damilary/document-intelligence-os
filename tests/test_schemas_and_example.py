"""Validate packaged schemas and the fictional Harborline fixture."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from importlib.resources import files
from pathlib import Path
from typing import ClassVar

import jsonschema

ROOT = Path(__file__).resolve().parent.parent
if os.environ.get("DOC_INTEL_TEST_SRC") == "1":
    sys.path.insert(0, str(ROOT / "src"))

from document_intelligence import (
    SCHEMA_VERSION,
    build_answer_register,
    build_intake_plan,
    run_intake,
)
from document_intelligence.register import write_register_bundle


class TestSchemasAndExample(unittest.TestCase):
    EXPECTED: ClassVar[set[str]] = {
        "intake-request.schema.json",
        "intake-plan.schema.json",
        "receipt.schema.json",
        "answer-register.schema.json",
        "manifest.schema.json",
    }

    def _schema_text(self, name: str) -> str:
        return files("document_intelligence").joinpath("_schemas", name).read_text(encoding="utf-8")

    def test_shared_schema_version_is_exposed(self) -> None:
        self.assertEqual(SCHEMA_VERSION, "1.0.0")

    def test_all_schema_files_are_valid_and_repo_mirror_matches_package(self) -> None:
        package_dir = files("document_intelligence").joinpath("_schemas")
        found = {item.name for item in package_dir.iterdir() if item.name.endswith(".schema.json")}
        self.assertEqual(found, self.EXPECTED)
        for name in sorted(self.EXPECTED):
            schema_text = self._schema_text(name)
            schema = json.loads(schema_text)
            self.assertEqual(schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
            jsonschema.Draft202012Validator.check_schema(schema)
            repo_schema = ROOT / "schemas" / name
            if repo_schema.is_file():
                self.assertEqual(repo_schema.read_text(encoding="utf-8"), schema_text)

    def test_harborline_fixture_validates_against_packaged_schemas(self) -> None:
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
            instances = {
                "intake-request.schema.json": request,
                "intake-plan.schema.json": plan,
                "receipt.schema.json": receipt,
                "answer-register.schema.json": register,
                "manifest.schema.json": manifest,
            }
            for name, instance in instances.items():
                jsonschema.validate(instance=instance, schema=json.loads(self._schema_text(name)))


if __name__ == "__main__":
    unittest.main()
