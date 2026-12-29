#!/usr/bin/env python3
"""Validate local Markdown links and the canonical EN/pt-BR documentation pairs."""

from __future__ import annotations

import re
import sys
from pathlib import Path
from urllib.parse import unquote


ROOT = Path(__file__).resolve().parents[2]
NON_DISTRIBUTION_REPORTS: set[Path] = set()
CANONICAL_PAIRS = (
    "GETTING_STARTED",
    "THREAT_MODEL",
    "USE_CASES",
    "CONFIGURATION",
    "EMAIL_TEMPLATES",
    "INSTALL",
    "INTEGRATOR",
    "OPERATIONS",
    "RELEASING",
    "SECURITY_MODEL",
    "TRACEABILITY",
)
NESTED_PAIRS = (
    "architecture/SYSTEM_DESIGN",
    "proof/README",
    "proof/performance-baselines",
    "reference/ENVIRONMENT_VARIABLES",
    "reference/SUPPORT_MATRIX",
    "release/RELEASE_GATES",
    *(f"runbooks/{p.stem}" for p in sorted((ROOT / "docs/runbooks").glob("*.md")) if not p.stem.endswith("-ptBR")),
)
LINK = re.compile(r"(?<!!)\[[^]]*]\(([^)]+)\)")


def fail(message: str, failures: list[str]) -> None:
    failures.append(message)


def main() -> int:
    failures: list[str] = []

    pairs = [ROOT / "docs" / stem for stem in (*CANONICAL_PAIRS, *NESTED_PAIRS)]
    pairs.extend([ROOT / "README", ROOT / "docs/README", ROOT / "deploy/golden/secrets/README"])
    pairs.extend(file.with_suffix("") for file in sorted((ROOT / "samples").glob("*/README.md")))
    for stem in pairs:
        english = stem.with_suffix(".md")
        portuguese = stem.with_name(stem.name + "-ptBR.md")
        if not english.is_file():
            fail(f"missing normative document: {english.relative_to(ROOT)}", failures)
        if not portuguese.is_file():
            fail(f"missing pt-BR pair: {portuguese.relative_to(ROOT)}", failures)
        if english.is_file() and portuguese.is_file():
            selector = f"[English]({english.name}) | [Português (Brasil)]({portuguese.name})"
            for document in (english, portuguese):
                if selector not in document.read_text(encoding="utf-8"):
                    fail(f"missing reciprocal selector: {document.relative_to(ROOT)}", failures)

    markdown_files = sorted(
        path for path in ROOT.rglob("*.md")
        if ".git" not in path.parts
        and "target" not in path.parts
        and "node_modules" not in path.parts
        and "dist" not in path.parts
        # Generated evidence backups (including third-party tool installations)
        # are excluded from Git/source/OCI, not part of the public doc corpus.
        and ".release-evidence-history" not in path.parts
        and path not in NON_DISTRIBUTION_REPORTS
    )
    for document in markdown_files:
        text = document.read_text(encoding="utf-8")
        for raw_target in LINK.findall(text):
            target = raw_target.strip().split(maxsplit=1)[0].strip("<>")
            if not target or target.startswith(("#", "http://", "https://", "mailto:")):
                continue
            target = unquote(target.split("#", 1)[0].split("?", 1)[0])
            resolved = (document.parent / target).resolve()
            if not resolved.exists():
                fail(
                    f"broken local link in {document.relative_to(ROOT)}: {raw_target}",
                    failures,
                )

    traceability = (ROOT / "docs/TRACEABILITY.md").read_text(encoding="utf-8")
    ids = re.findall(r"^\| (AK-\d{3}) \|", traceability, flags=re.MULTILINE)
    expected = [f"AK-{number:03d}" for number in range(1, 38)]
    if ids != expected:
        fail(f"traceability IDs are incomplete or unordered: {ids}", failures)

    if failures:
        print("Documentation validation failed:", file=sys.stderr)
        for failure in failures:
            print(f"- {failure}", file=sys.stderr)
        return 1

    print(
        f"Documentation validation passed: {len(markdown_files)} Markdown files, "
        f"{len(pairs)} EN/pt-BR pairs, 37 AK rows."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
