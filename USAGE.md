# Using the Gateway — Operator's Guide (Windows / Ryan's desktop)

> The gateway is an **approval-gated MCP stdio proxy**. Agents (Kimi Code, Copilot
> CLI/Desktop/Cloud, Hermes, MiniMax) talk to it over stdio JSON-RPC. It decides —
> per call, from `config/catalog.yaml` + `policy/default.json` — whether a tool call
> is allowed, denied, or queued for your out-of-band approval. Nothing destructive
> executes without you saying so, and approvals never touch stdin.

---

## 1. What's installed where (this machine)

| Piece | Path |
|---|---|
| Repo | `C:\Users\ryanf\.minimax-agent\mcp-approval-gateway` |
| Python (isolated venv) | `<repo>\.venv\Scripts\python.exe` |
| Tool catalog (edit this to add/remove tools) | `<repo>\config\catalog.yaml` |
| Command allowlist policy | `<repo>\policy\default.json` |
| Secret-redaction patterns | `<repo>\policy\redaction.json` |
| Audit log (hash-chained JSONL) | `<repo>\var\audit.jsonl` |
| Approval queue (file transport) | `<repo>\var\approval-out\` |
| Approval store (persistent) | `<repo>\var\approvals.jsonl` |
| Pointer/metadata record | `C:\Users\ryanf\.minimax-agent\projects\pocket\gateway.config.json` |
| Registered as MCP server | `C:\Users\ryanf\.kimi-code\mcp.json` (server name: `gateway`) |

## 2. Run it by hand

```powershell
C:\Users\ryanf\.minimax-agent\mcp-approval-gateway\.venv\Scripts\python.exe -m gateway `
  --config C:\Users\ryanf\.minimax-agent\mcp-approval-gateway\config\catalog.yaml `
  --approval-transport file `
  --approval-out-dir C:\Users\ryanf\.minimax-agent\mcp-approval-gateway\var\approval-out
```

It speaks MCP on stdin/stdout — normally you don't run it by hand; the MCP client
(Kimi, Copilot) spawns it. `--no-approval-server` skips the HTTP API (tests only).

Useful flags: `--approval-port 8813` · `--audit <path>` · `--policy <path>` ·
`--no-policy` (legacy catalog-only mode) · `--redaction-patterns <path>` ·
`--approval-transport {file|webhook|telegram|none}`

## 3. Connect a client

Any MCP client that supports stdio servers points at the venv python with the args
above. Kimi Code example (already done — see `~/.kimi-code/mcp.json`):

```json
"gateway": {
  "command": "C:\\Users\\ryanf\\.minimax-agent\\mcp-approval-gateway\\.venv\\Scripts\\python.exe",
  "args": ["-m", "gateway",
    "--config", "C:\\Users\\ryanf\\.minimax-agent\\mcp-approval-gateway\\config\\catalog.yaml",
    "--approval-transport", "file",
    "--approval-out-dir", "C:\\Users\\ryanf\\.minimax-agent\\mcp-approval-gateway\\var\\approval-out"]
}
```

Same shape works in Copilot's `mcp-config.json` and Hermes' `mcp.json`.

## 4. The tools it exposes

Defined in `config/catalog.yaml`. Currently:

| Tool | Risk | Behaviour |
|---|---|---|
| `filesystem.read` | low | Allowed under `C:\Users\ryanf\*` and `Z:\*`; `.ssh` denied |
| `filesystem.write` | high | **Approval required**; only the Cassius workbench, `.minimax-agent`, `~/.kimi-code/skills`, `cassius-method`; `.ssh`, `Z:\green keys`, `C:\Windows` denied |
| `shell.exec` | critical | **Approval required**; command must also fullmatch the v0.2.1 policy allowlist (read-only git, ls/cat/grep, pytest, etc.) |
| `hermes.sync` | medium | push/pull |
| `audit_query` | — | Built-in: read the last N audit entries |
| `policy_list` | — | Built-in: show the loaded command policy |

**Adding a tool = one YAML edit.** Add a block to `config/catalog.yaml`; every
connected client sees it on its next spawn. Match semantics: `allow`/`deny` are
fnmatch globs on string arg values; `allow_commands`/`deny_commands` are regexes.
Deny always wins. `risk: critical` tools MUST have `requires_approval: true` or
they're auto-denied.

## 5. Approving a queued call

When a call needs approval it lands in the queue and the agent sees
"approval timed out" or a pending state until you act.

**File transport (default):** a JSON request file appears in `var\approval-out\`.
Write the response file (same transport writes it back) with your decision.

**HTTP API (port 8813):** starts with the gateway unless `--no-approval-server`.
Query/respond to pending approvals there.

**Telegram (experimental):** `--approval-transport telegram --telegram-chat-id <id>`
with `MCP_GATEWAY_ALLOW_EXPERIMENTAL_TRANSPORTS=1` and
`MCP_GATEWAY_TELEGRAM_BOT_TOKEN` in the environment (token never on the command line).

## 6. Safety model (what you get for free)

- **Deny by default** — a tool not in the catalog is denied; a command not in the
  policy is denied.
- **Redaction** — args listed in a tool's `redaction:` block, plus the patterns in
  `policy/redaction.json`, are scrubbed before anything hits the audit log.
- **Audit** — every call (allowed, denied, approved, executed) lands in
  `var/audit.jsonl`, hash-chained. If the audit log is unwritable, the gateway
  refuses to act rather than act silently.
- **Sandbox** — shell commands run with timeouts and cwd jails (`allowed_cwds`).

## 7. Maintenance

- **Tests:** `<repo>\.venv\Scripts\python.exe -m pytest -q` (151 passing as of 2026-07-27)
- **Upgrade deps:** `<repo>\.venv\Scripts\python.exe -m pip install -e ".[dev]" --upgrade`
- **Local fixes pending upstream:** two bug fixes in `gateway/stdio.py`
  (filesystem backend arg passing; policy argv0 split for multi-word commands) —
  committed locally 2026-07-27.
