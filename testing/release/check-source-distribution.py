#!/usr/bin/env python3
"""Check the frozen source asset that operators will extract."""

import sys
import tarfile
from pathlib import PurePosixPath


version, path = sys.argv[1:]
root = f"authkit-{version}"
required = {
    "README.md", "README-ptBR.md", "docs/INSTALL.md", "docs/INSTALL-ptBR.md",
    "docs/EMAIL_TEMPLATES.md", "docs/EMAIL_TEMPLATES-ptBR.md",
    "deploy/golden/.env.example", "deploy/golden/Caddyfile", "deploy/golden/compose.yml",
    "deploy/golden/registration-modes/public.env", "deploy/golden/registration-modes/restricted.env",
    "deploy/golden/init-database-roles.sh", "deploy/golden/redis-entrypoint.sh",
    "deploy/golden/secrets/README.md", "deploy/golden/secrets/README-ptBR.md",
    "deploy/scripts/preflight-config.sh",
}
secret_dir = "deploy/golden/secrets"
guides = {"README.md", "README-ptBR.md"}
with tarfile.open(path, "r:gz") as archive:
    files = {}
    for member in archive:
        parts = PurePosixPath(member.name).parts
        if not parts or parts[0] != root or ".." in parts:
            sys.exit("Unexpected path outside the versioned distribution")
        name = "/".join(parts[1:])
        if name.startswith(secret_dir + "/") and name.removeprefix(secret_dir + "/") not in guides:
            sys.exit("Unexpected member in the archive's golden secret directory")
        if member.isfile():
            files[name] = member
    if missing := required - files.keys():
        sys.exit("Missing distribution files: " + ", ".join(sorted(missing)))
    for name in required:
        if name.endswith(".sh") and not files[name].mode & 0o111:
            sys.exit(f"Deployment script is not executable: {name}")
    if {"authkit-v0.1-final-audit-v5-reviewed.md", "AUTHKIT_V0.1_RELEASE_SPEC.md",
        "AUTHKIT_V0.1_RELEASE_SPEC-ptBR.md"} & files.keys():
        sys.exit("Temporary audit documents belong outside the distribution")
print(f"Verified golden deployment contents in {root}")
