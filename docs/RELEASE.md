# Release Process

This document describes how `mcp-approval-gateway` releases are produced,
signed, and published to the MCP marketplace.

## Versioning

We follow Semantic Versioning:
- **Major** (X.0.0) - breaking API changes
- **Minor** (0.X.0) - backward-compatible feature additions
- **Patch** (0.0.X) - backward-compatible bug fixes

## Build Pipeline (GitHub Actions)

`.github/workflows/release.yml` runs on every tag matching `v*`:

1. Checkout source at tag
2. Setup Python 3.11 / 3.12 / 3.13 matrix
3. Install: `pip install -e ".[dev]"`
4. Run tests: `pytest --cov=gateway --cov-report=xml`
5. Run linter: `ruff check gateway tests`
6. Build wheel + sdist: `python -m build`
7. **Generate SBOM**: `python scripts/build_sbom.py --format cyclonedx --output dist/sbom.cdx.json`
8. **Generate provenance**: `python scripts/build_provenance.py --tag $TAG --output dist/provenance.json`
9. Sign artifacts with `cosign sign-blob` (keyless, OIDC)
10. Attach signed artifacts + SBOM + provenance to GitHub Release

## Provenance Attestation

Every release includes a SLSA-style provenance file (`provenance.json`):

```json
{
  "buildType": "https://github.com/thehairlesshorseman/mcp-approval-gateway/releases/tag/v0.1.0",
  "materials": [ /* git SHA, deps */ ],
  "invocation": {
    "configSource": { "uri": "git+https://github.com/...", "digest": { "sha1": "..." } }
  },
  "metadata": {
    "buildStartedOn": "2026-06-29T...",
    "buildFinishedOn": "2026-06-29T...",
    "completeness": { "arguments": true, "environment": true, "materials": true },
    "reproducible": true
  }
}
```

## SBOM

Generated as CycloneDX 1.5 JSON via `scripts/build_sbom.py`. Includes:
- Package name, version, license
- Purl (Package URL) for each dependency
- SHA-256 of the installed wheel file

## Verification

After downloading a release, users can verify with:

```bash
cosign verify-blob \
  --signature dist/mcp_approval_gateway-0.1.0-py3-none-any.whl.sig \
  --certificate-identity-regexp "https://github.com/thehairlesshorseman/mcp-approval-gateway" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  dist/mcp_approval_gateway-0.1.0-py3-none-any.whl
```

## Marketplace Submission

For the MCP marketplace, the following artifacts are uploaded:
- `mcp_approval_gateway-X.Y.Z-py3-none-any.whl`
- `mcp_approval_gateway-X.Y.Z.tar.gz`
- `sbom.cdx.json`
- `provenance.json`
- `MANIFEST.in` (from source)

Marketplace metadata is auto-generated from `pyproject.toml`:
- name, version, description, keywords
- Python version requirement
- License (MIT)
