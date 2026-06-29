# mcp-approval-gateway

**Approval-gated MCP gateway for securely bridging web agents to desktop clients.**

A single MCP stdio proxy that fans out to a configurable tool catalog, enforces
deny-by-default allowlists, queues destructive operations for out-of-band approval,
redacts secrets in audit logs, sandboxes subprocess execution, and emits
SLSA-provenance-signed release artifacts.

## Why

When a remote Copilot (Cloud / Desktop / CLI) talks to local tools (filesystem,
shell, etc.) over MCP stdio, interactive prompts on stdin corrupt the
JSON-RPC stream (`^[[D` escape codes visible mid-message). The gateway solves
this by **never** touching stdin for approval — all approvals flow out-of-band
over an HTTP API + persistent JSONL queue.

## Architecture

```
WORKERS (Copilot CLI/Desktop/Cloud)
        │ stdio MCP (JSON-RPC, no prompts)
        ▼
GATEWAY (this project)
        │ catalog (which tools allowed)
        │ allowlist (which commands allowed)
        │ redaction (sanitize args before log)
        │ audit (JSONL of every call)
        │ approval (queue destructive ops)
        │ sandbox (subprocess isolation)
        ▼
BACKEND (filesystem / shell / network)
```

Adding an MCP server is a **single YAML edit** in `config/catalog.yaml` — all
clients see it automatically. Memory is delegated to ContextKeep (or built-in).

## Chains (build order)

- **Chain 1-2**: Stand up repo + CI scaffold (`pyproject.toml`, `pytest`, ruff)
- **Chain 3**: Non-interactive stdio proxy (NEVER writes to stdin)
- **Chain 4**: Tool catalog (YAML registry, hot-reload)
- **Chain 5**: Out-of-band approval queue (HTTP API + JSONL)
- **Chain 6**: Deny-by-default allowlist (command matcher)
- **Chain 7**: Audit log (JSONL, hash-chained)
- **Chain 8**: Secret redaction (regex + key pattern detector)
- **Chain 9**: Sandbox (subprocess isolation, timeouts, resource caps)
- **Chain 10**: Tests + release provenance (SLSA)

## Quick start

```bash
pip install -e ".[dev]"
cp config/catalog.example.yaml config/catalog.yaml
mcp-gateway --config config/catalog.yaml
```

Then point any MCP client at the gateway's stdio.

## License

MIT