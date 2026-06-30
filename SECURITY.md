# Security Policy

## Threat Model

`mcp-approval-gateway` is a stdio MCP proxy that bridges remote Copilot agents
(CLI, Desktop, Cloud) to local tools (filesystem, shell, network) over a
deny-by-default allowlist with out-of-band approval for destructive operations.

The threat we mitigate: **interactive prompts on stdin corrupt the JSON-RPC stream**
(`^[[D` escape codes appear mid-message, breaking protocol). Our model is:
MCP stdio is a non-interactive transport. **Approval flows out-of-band over HTTP.**

## Reporting a Vulnerability

Email: security@example.com
PGP: see `docs/SECURITY_PGP.asc` (TODO)

We aim to acknowledge within 48 hours and patch within 7 days for critical issues.

## Supported Versions

| Version | Supported          |
|---------|--------------------|
| 0.1.x   | :white_check_mark: |

## Security Guarantees

1. **No stdin writes** - The proxy never writes to its stdin. All approval
   prompts flow over the HTTP API on 127.0.0.1:8813 (or custom port).
2. **Deny-by-default** - Tools not in the catalog are unreachable. Commands not
   in the allowlist are rejected with `-32004 denied: ...`.
3. **Hash-chained audit** - Every tool call writes an `AuditEntry` whose hash
   includes the prior entry hash. `AuditLog.verify()` rejects any tampering.
4. **Secret redaction** - All audit entries pass through `gateway.redaction`
   before persistence. Patterns covered: OpenAI, Anthropic, GitHub, Slack,
   AWS, Google, JWT, PEM private keys.
5. **Sandboxed execution** - Subprocess commands run with:
   - Per-tool timeout (`Sandbox.default_timeout_ms`, overridable per call)
   - `allowed_cwds` guard (rejects cwd outside configured roots)
   - SIGKILL on overrun (no zombie processes)
6. **Out-of-band approval** - Destructive operations queue a JSONL request.
   A human reviews and POSTs to `/grant` or `/deny`. The MCP stdio caller
   blocks until a verdict arrives.
7. **Provenance** - Every release includes a CycloneDX SBOM and a
   SLSA-style provenance attestation. See `docs/RELEASE.md`.

## Operational Notes

- Bind the approval HTTP server to `127.0.0.1` only. Never expose to LAN/internet.
- Set `--audit` to a path on encrypted storage.
- Rotate the audit log daily (handled by `AuditLog` rotation policy).
- Review the audit log weekly for failed denials (possible probing).
