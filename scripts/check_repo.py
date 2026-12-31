#!/usr/bin/env python3
"""Repository hygiene, privacy, license, schema, and version checks."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tomllib
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parent.parent

SKIP_DIRS = {
    ".git", ".venv", "venv", "__pycache__", ".pytest_cache", ".mypy_cache",
    ".ruff_cache", ".tox", ".nox", "build", "dist", "htmlcov", ".coverage",
}
TEXT_SUFFIXES = {
    ".py", ".md", ".txt", ".json", ".toml", ".yml", ".yaml", ".cfg",
    ".ini", ".sh", ".rst",
}
NO_SUFFIX_TEXT = {"LICENSE", "NOTICE", ".gitignore"}
FORBIDDEN_SUFFIXES = {".csv", ".html", ".ps1"}
EMOJI_RE = re.compile(
    "[\U0001F300-\U0001FAFF\U00002600-\U000027BF\U0001F1E6-\U0001F1FF]"
)
INTERNATIONAL_PHONE_RE = re.compile(r"(?<!\d)\+\d{1,3}[\s-]?\d{3}[\s-]?\d{3}[\s-]?\d{4}(?!\d)")
NIGERIAN_PHONE_RE = re.compile(
    r"(?<!\d)(?:\+234|234|0)[ -]?(?:70|80|81|90|91)[ -]?\d{3}[ -]?\d{4}(?!\d)"
)
WEBMAIL_RE = re.compile(
    r"[A-Za-z0-9._%+-]+@(?:(?:gmail|yahoo|outlook|hotmail|icloud)\.com|proton\.me|protonmail\.com)",
    re.IGNORECASE,
)
WINDOWS_PATH_RE = re.compile(r"[A-Za-z]:\\Users\\[^\\\s]+", re.IGNORECASE)
POSIX_PATH_RE = re.compile(r"(?:/Users/|/home/)[A-Za-z0-9._-]+/")
PEM_HEADER_RE = re.compile("BEGIN" + r"\s+(?:RSA|OPENSSH|EC|PGP)\s+PRIVATE\s+KEY")
MARKDOWN_LINK_RE = re.compile(
    r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+['\"][^'\"]*['\"])?\)"
)

API_PREFIXES = (
    "sk" + "-",
    "ghp" + "_",
    "github_pat" + "_",
    "A" + "KIA",
    "A" + "Iza",
    "xoxb" + "-",
    "xoxp" + "-",
)
API_KEY_RE = re.compile(
    r"\b(?:" + "|".join(re.escape(prefix) for prefix in API_PREFIXES) + r")[A-Za-z0-9_-]{6,}\b"
)
GENERIC_PII_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("INTERNATIONAL_PHONE_NUMBER", INTERNATIONAL_PHONE_RE),
    ("NIGERIAN_PHONE_NUMBER", NIGERIAN_PHONE_RE),
    ("WEBMAIL_ADDRESS", WEBMAIL_RE),
    ("LOCAL_WINDOWS_PATH", WINDOWS_PATH_RE),
    ("LOCAL_POSIX_HOME_PATH", POSIX_PATH_RE),
    ("PRIVATE_KEY_HEADER", PEM_HEADER_RE),
    ("API_KEY_PREFIX", API_KEY_RE),
)


def _should_skip_directory(name: str) -> bool:
    return name in SKIP_DIRS or name.endswith(".egg-info") or name.startswith(".venv")


def _load_denylist(denylist_path: Path | None) -> list[re.Pattern[str]]:
    if denylist_path is None:
        env_path = os.environ.get("CHECK_REPO_DENYLIST_FILE")
        if env_path:
            denylist_path = Path(env_path)
    if denylist_path is None or not denylist_path.is_file():
        return []
    patterns: list[re.Pattern[str]] = []
    for line in denylist_path.read_text(encoding="utf-8").splitlines():
        term = line.strip()
        if term and not term.startswith("#"):
            patterns.append(re.compile(term, re.IGNORECASE))
    return patterns


def _markdown_link_errors(path: Path, root: Path, text: str) -> list[str]:
    errors: list[str] = []
    for match in MARKDOWN_LINK_RE.finditer(text):
        target = match.group(1)
        parsed = urlsplit(target)
        if parsed.scheme or target.startswith("//") or not parsed.path:
            continue
        relative = Path(unquote(parsed.path))
        if relative.is_absolute():
            continue
        resolved = (path.parent / relative).resolve()
        if not resolved.exists():
            errors.append(f"{path.relative_to(root).as_posix()}: broken relative Markdown link ({target})")
    return errors


def _walk_files(root: Path) -> tuple[list[Path], list[str]]:
    files: list[Path] = []
    errors: list[str] = []
    for current, dirs, names in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current)
        retained: list[str] = []
        for name in sorted(dirs):
            directory = current_path / name
            if _should_skip_directory(name):
                continue
            if directory.is_symlink():
                errors.append(f"{directory.relative_to(root).as_posix()}: symlink directory is not allowed")
                continue
            retained.append(name)
        dirs[:] = retained
        for name in sorted(names):
            path = current_path / name
            if path.is_symlink():
                errors.append(f"{path.relative_to(root).as_posix()}: symlink file is not allowed")
                continue
            files.append(path)
    return files, errors


def _check_license_and_metadata(root: Path) -> list[str]:
    errors: list[str] = []
    license_path = root / "LICENSE"
    notice_path = root / "NOTICE"
    try:
        license_text = license_path.read_text(encoding="utf-8")
        notice_text = notice_path.read_text(encoding="utf-8")
        required_license_sections = (
            "Apache License",
            "Version 2.0",
            "1. Definitions.",
            "9. Accepting Warranty or Additional Liability.",
            "END OF TERMS AND CONDITIONS",
            "APPENDIX:",
        )
        for section in required_license_sections:
            if section not in license_text:
                errors.append(f"LICENSE: missing canonical Apache content ({section})")
        if (
            "Copyright 2026" not in notice_text
            or "Veloce Creative" not in notice_text
            or "APPENDIX:" in notice_text
        ):
            errors.append("NOTICE: missing project attribution or contains misplaced Apache Appendix")
        if re.search(r"(?m)^Copyright\s+20\d\d\b", license_text):
            errors.append("LICENSE: custom copyright attribution must live in NOTICE")
    except OSError as exc:
        errors.append(f"LICENSE/NOTICE: unable to read license files ({exc})")

    canonical = root / "src" / "document_intelligence" / "_schemas"
    public = root / "schemas"
    expected = {
        "intake-request.schema.json",
        "intake-plan.schema.json",
        "receipt.schema.json",
        "answer-register.schema.json",
        "manifest.schema.json",
    }
    if canonical.is_dir() and public.is_dir():
        canonical_names = {p.name for p in canonical.glob("*.schema.json")}
        public_names = {p.name for p in public.glob("*.schema.json")}
        if canonical_names != expected or public_names != expected:
            errors.append("schemas: canonical and public schema sets do not match the required five files")
        for name in sorted(expected):
            left, right = canonical / name, public / name
            if not left.is_file() or not right.is_file():
                errors.append(f"schemas: missing packaged or public mirror ({name})")
            elif left.read_bytes() != right.read_bytes():
                errors.append(f"schemas: packaged/public parity mismatch ({name})")
    else:
        errors.append("schemas: packaged or public schema directory is missing")

    try:
        project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]
        version_text = (root / "src" / "document_intelligence" / "_version.py").read_text(encoding="utf-8")
        version_match = re.search(r'(?m)^__version__\s*=\s*["\']([^"\']+)["\']', version_text)
        if "version" not in project.get("dynamic", []) or version_match is None:
            errors.append("version: pyproject.toml must use the single-source _version.py value")
        if project.get("license") != "Apache-2.0":
            errors.append("license: PEP 639 expression must be Apache-2.0")
        if project.get("license-files") != ["LICENSE", "NOTICE"]:
            errors.append("license: license-files must include LICENSE and NOTICE")
        for module in ("__init__.py", "planner.py", "intake.py", "register.py"):
            module_text = (root / "src" / "document_intelligence" / module).read_text(encoding="utf-8")
            if module == "__init__.py":
                if "from ._version import" not in module_text or "__version__" not in module_text:
                    errors.append("version: package __version__ is not imported from _version.py")
                if "SCHEMA_VERSION" not in module_text:
                    errors.append("schema version: package SCHEMA_VERSION is not imported from _version.py")
            elif "from ._version import SCHEMA_VERSION" not in module_text:
                errors.append(f"schema version: {module} does not import shared SCHEMA_VERSION")
    except (OSError, KeyError, tomllib.TOMLDecodeError) as exc:
        errors.append(f"version metadata: unable to validate package metadata ({exc})")
    return errors


def check_repo(root: Path = ROOT, denylist_path: Path | None = None) -> list[str]:
    errors: list[str] = []
    extra_patterns = _load_denylist(denylist_path)
    files, walk_errors = _walk_files(root)
    errors.extend(walk_errors)

    for path in sorted(files):
        rel = path.relative_to(root).as_posix()
        suffix = path.suffix.lower()
        lower_name = path.name.lower()
        if lower_name == ".env" or lower_name.startswith(".env.") or suffix in {".pem", ".key"}:
            errors.append(f"{rel}: sensitive filename is not allowed")
            continue
        if suffix in FORBIDDEN_SUFFIXES:
            errors.append(f"{rel}: forbidden repository file suffix ({suffix})")
            continue
        if suffix not in TEXT_SUFFIXES and path.name not in NO_SUFFIX_TEXT:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            errors.append(f"{rel}: unable to read text file ({exc})")
            continue

        if "\u2014" in text:
            errors.append(f"{rel}: contains em-dash (U+2014)")
        if "\u2013" in text:
            errors.append(f"{rel}: contains en-dash (U+2013)")
        if EMOJI_RE.search(text):
            errors.append(f"{rel}: contains raw emoji character")

        for label, pattern in GENERIC_PII_PATTERNS:
            if pattern.search(text):
                errors.append(f"{rel}: matched {label}")
        for pattern in extra_patterns:
            if pattern.search(text):
                errors.append(f"{rel}: matched local denylist pattern '{pattern.pattern}'")

        if suffix == ".json":
            try:
                json.loads(text)
            except json.JSONDecodeError as exc:
                errors.append(f"{rel}: invalid JSON ({exc})")
        if suffix == ".md":
            errors.extend(_markdown_link_errors(path, root, text))

    errors.extend(_check_license_and_metadata(root))
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check repository hygiene, JSON validity, privacy, and package parity.")
    parser.add_argument("--denylist", type=Path, default=None, help="Optional local denylist file (one regex per line).")
    args = parser.parse_args(argv)
    errors = check_repo(denylist_path=args.denylist)
    if errors:
        for error in errors:
            print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print("PASS: repository hygiene, sensitive file, link, schema, license, and version checks are clean.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
