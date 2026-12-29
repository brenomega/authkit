#!/usr/bin/env python3
"""Generate the canonical environment-variable inventory from normative runtime sources."""

from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
SOURCES = (
    ROOT / "src/main/resources/application.yml",
    ROOT / "src/main/resources/application-prod.yml",
    ROOT / "deploy/golden/compose.yml",
)
OUTPUT = ROOT / "docs/reference/ENVIRONMENT_VARIABLES.md"
PATTERN = re.compile(r"\$\{([A-Z][A-Z0-9_]*)([^}]*)\}")

entries: dict[str, list[tuple[str, int, bool, str | None]]] = {}
for source in SOURCES:
    for number, line in enumerate(source.read_text(encoding="utf-8").splitlines(), 1):
        for match in PATTERN.finditer(line):
            suffix = match.group(2)
            is_required = suffix == "" or suffix.startswith(":?") or suffix.startswith("?")
            default = None
            if not is_required:
                if suffix.startswith(":-"):
                    default = suffix[2:]
                elif suffix.startswith(":") or suffix.startswith("-"):
                    default = suffix[1:]
            entries.setdefault(match.group(1), []).append(
                (source.relative_to(ROOT).as_posix(), number, is_required, default))

def generate(portuguese: bool) -> None:
    def text(en, pt):
        return pt if portuguese else en

    lines = [
        text("# Environment variables", "# Variáveis de ambiente"),
        "",
        "[English](ENVIRONMENT_VARIABLES.md) | [Português (Brasil)](ENVIRONMENT_VARIABLES-ptBR.md)",
        "",
        text("English is authoritative when translations differ.", "Em caso de divergência, prevalece o texto em inglês."),
        "",
        text("Generated from the runtime and golden Compose configuration. Regenerate with",
             "Gerado a partir da configuração de execução e do Compose de referência. Regenere com")
        + " `testing/proof/generate-configuration-reference.py`.",
        "",
        text("A required value applies to at least one deployment path. The application validates type and security constraints. See the cited source for conditions by profile.",
             "Um valor obrigatório se aplica a pelo menos um caminho de implantação. A aplicação valida tipos e restrições de segurança. Consulte a origem indicada para condições por perfil."),
        "",
        text("| Variable | Required or default | Source |", "| Variável | Obrigatoriedade ou padrão | Origem |"),
        "|---|---|---|",
    ]
    for name in sorted(entries):
        uses = entries[name]
        required = any(is_required for _, _, is_required, _ in uses)
        defaults = sorted({value for _, _, _, value in uses if value})
        if required:
            condition = text("Required", "Obrigatório")
        elif defaults:
            condition = ", ".join(f"`{value}`" for value in defaults)
        else:
            condition = text("Depends on feature", "Depende do recurso")
        refs = ", ".join(f"`{path}:{number}`" for path, number, _, _ in uses)
        lines.append(f"| `{name}` | {condition} | {refs} |")
    output = OUTPUT.with_name("ENVIRONMENT_VARIABLES-ptBR.md") if portuguese else OUTPUT
    output.write_text("\n".join(lines) + "\n", encoding="utf-8")


generate(False)
generate(True)
