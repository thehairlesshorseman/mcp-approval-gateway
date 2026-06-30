#!/usr/bin/env python3
"""Generate CycloneDX 1.5 SBOM from installed dependencies.

Walks the package metadata for this project's runtime deps and emits a
CycloneDX JSON document with purls + SHA-256 of installed wheels.

Usage:
    python scripts/build_sbom.py --output dist/sbom.cdx.json

Designed to run in CI after `pip install -e ".[dev]"` succeeds.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from importlib import metadata
from pathlib import Path

# Purl type for PyPI packages
PURL_TYPE_PYPI = "pypi"


def sha256_of_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def collect_packages(project_name: str) -> list[dict]:
    """Collect metadata + installed file location for each package."""
    out: list[dict] = []
    # Skip our own package + pip/setuptools/wheel - those are not deps we ship
    skip = {project_name.lower(), "pip", "setuptools", "wheel", "pkg-resources"}
    for dist in metadata.distributions():
        name = (dist.metadata["Name"] or "").lower()
        if not name or name in skip:
            continue
        version = dist.version
        license_name = ""
        for classifier in dist.metadata.get_all("Classifier") or []:
            if classifier.startswith("License ::"):
                license_name = classifier.split("::")[-1].strip()
                break
        if not license_name:
            license_name = (dist.metadata.get("License") or "").strip() or "UNKNOWN"
        # Locate a real installed file via dist.files for SHA-256
        sha256 = ""
        try:
            for f in dist.files or []:
                if str(f).endswith(".py"):
                    candidate = Path(dist.locate_file(str(f)))
                    if candidate.is_file():
                        sha256 = sha256_of_file(candidate)
                        break
        except Exception:
            pass
        out.append(
            {
                "name": dist.metadata["Name"],
                "version": version,
                "license": license_name,
                "purl": f"pkg:{PURL_TYPE_PYPI}/{dist.metadata['Name'].lower()}@{version}",
                "sha256": sha256,
            }
        )
    out.sort(key=lambda p: p["name"].lower())
    return out


def to_cyclonedx(packages: list[dict], project_name: str, project_version: str) -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{project_name}-{project_version}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "component": {
                "type": "application",
                "bom-ref": f"pkg:pypi/{project_name.lower()}@{project_version}",
                "name": project_name,
                "version": project_version,
            },
            "tools": [
                {
                    "vendor": "thehairlesshorseman",
                    "name": "build_sbom.py",
                    "version": "1.0.0",
                }
            ],
        },
        "components": [
            {
                "type": "library",
                "bom-ref": p["purl"],
                "name": p["name"],
                "version": p["version"],
                "licenses": [{"license": {"name": p["license"]}}],
                "purl": p["purl"],
                "hashes": ([{"alg": "SHA-256", "content": p["sha256"]}] if p["sha256"] else []),
            }
            for p in packages
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", "-o", type=Path, default=Path("dist/sbom.cdx.json"))
    parser.add_argument("--project-name", default="mcp-approval-gateway")
    parser.add_argument("--project-version", default="0.1.0")
    args = parser.parse_args()

    packages = collect_packages(args.project_name)
    sbom = to_cyclonedx(packages, args.project_name, args.project_version)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(sbom, indent=2, sort_keys=True))
    print(f"Wrote {args.output} with {len(packages)} components", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
