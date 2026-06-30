# Changelog

All notable changes to this project are documented here. The format follows
Keep a Changelog and the project adheres to Semantic Versioning.

## 0.1.0 - 2026-06-29 - Initial marketplace release

### Added
- Audit log - append-only hash-chained JSONL with verify() round-trip integrity.
- Allowlist - deny-by-default evaluator with fnmatch arg matching and re.search command matching.
- Approval queue - JSONL ledger plus stdlib HTTP server on port 8813 (submit, grant, deny, list, expire).
- Sandbox - subprocess isolation with per-tool timeout, allowed_cwds guard, SIGKILL on overrun.
- Secret redaction - token redaction (sk-, sk-ant-, ghp_, github_pat_, xox-, AKIA, AIza, JWT, PEM).
- Stdio proxy - non-interactive JSON-RPC over stdin/stdout. Never writes to stdin.
- Catalog - declarative YAML tool registry with FLAT schema.
- CLI - mcp-gateway / python -m gateway entry point.
- Public API - 15 exports from gateway package.
- Test harness - 35 tests across 4 chain modules.
- SBOM - CycloneDX 1.5 JSON generated at build time via scripts/build_sbom.py.
- Release provenance - GitHub Actions builds signed release artifacts.

### Security
- All destructive operations require out-of-band approval via HTTP API.
- All audit entries pass through secret redaction before persistence.
- All subprocess commands run with timeout plus cwd allowlist.
- All hash chains use SHA-256 with canonical JSON serialization.
