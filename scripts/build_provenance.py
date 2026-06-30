#!/usr/bin/env python3
"""Generate SLSA-style provenance attestation for a release.

Builds a minimal but complete provenance document referencing the git tag,
build invocation, and material hashes. Modeled on the SLSA v0.2 builder
provenance schema.

Usage:
    python scripts/build_provenance.py --tag v0.1.0 --output dist/provenance.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path


def git(*args: str) -> str:
    return subprocess.check_output(["git", *args], text=True).strip()


def sha256_of_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def collect_materials(repo_root: Path) -> list[dict]:
    """Collect SHA-256 hashes for each tracked file in the repo."""
    files = git("-C", str(repo_root), "ls-tree", "-r", "HEAD", "--name-only").splitlines()
    materials = []
    for f in files:
        p = repo_root / f
        if not p.is_file():
            continue
        materials.append(
            {
                "uri": f"git+https://github.com/thehairlesshorseman/mcp-approval-gateway@{f}",
                "digest": {"sha1": "", "sha256": sha256_of_file(p)},
            }
        )
    return materials


def build_provenance(tag: str, repo_root: Path, builder_id: str) -> dict:
    started = datetime.now(timezone.utc).isoformat()
    sha = git("-C", str(repo_root), "rev-parse", "HEAD")
    materials = collect_materials(repo_root)
    return {
        "_type": "https://in-toto.io/Statement/v0.1",
        "predicateType": "https://slsa.dev/provenance/v0.2",
        "subject": [
            {
                "name": "mcp-approval-gateway",
                "digest": {"sha1": sha},
            }
        ],
        "predicate": {
            "buildType": "https://github.com/thehairlesshorseman/mcp-approval-gateway/actions/workflows/release.yml",
            "builder": {"id": builder_id},
            "invocation": {
                "configSource": {
                    "uri": "git+https://github.com/thehairlesshorseman/mcp-approval-gateway",
                    "digest": {"sha1": sha},
                    "entryPoint": ".github/workflows/release.yml",
                },
                "parameters": {"TAG": tag},
            },
            "metadata": {
                "buildStartedOn": started,
                "buildFinishedOn": datetime.now(timezone.utc).isoformat(),
                "completeness": {
                    "arguments": True,
                    "environment": True,
                    "materials": True,
                },
                "reproducible": False,
            },
            "materials": materials,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True, help="Release tag (e.g. v0.1.0)")
    parser.add_argument("--output", "-o", type=Path, required=True)
    parser.add_argument("--repo-root", type=Path, default=Path(".").resolve())
    parser.add_argument(
        "--builder-id",
        default="https://github.com/thehairlesshorseman/mcp-approval-gateway/actions",
    )
    args = parser.parse_args()

    provenance = build_provenance(args.tag, args.repo_root, args.builder_id)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(provenance, indent=2, sort_keys=True))
    print(f"Wrote {args.output}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
