# `anitya-mcp-server` — AnityaLab Zero-Dependency Deterministic MCP Server

> 100% Python 3 standard library (`>= 3.9`) · Zero `pip` dependencies · Zero network calls · Apache-2.0 License  
> Maintainer: **AnityaLab (Zhiyang Guo)** · [Offline Web Tools](https://anityalab.github.io/anitya-tools/) · [Pro & Batch API](https://anityalab.github.io/anitya-tools/pro.html) · [GitHub](https://github.com/AnityaLab/anitya-mcp-server)

`anitya-mcp-server` exposes five deterministic, offline-first engineering and security tools over the Model Context Protocol (MCP) JSON-RPC 2.0 `stdio` transport (supporting both standard newline-delimited JSON-RPC and `Content-Length` LSP framing).

## Included Deterministic Tools (5)

| Tool | Purpose | Output |
| --- | --- | --- |
| `audit_docker_compose` | Audits `docker-compose.yml` for UFW `0.0.0.0` bypass, `docker.sock` mounts, `privileged: true`, dangerous `cap_add`, hardcoded secrets, missing `mem_limit`/`read_only`/`internal` networks, and `:latest` tags | `score` (0-100), `grade`, `passed`, structured `findings` |
| `validate_sarif_report` | Validates SARIF 2.1.0 schema, counts findings by `level`/`ruleId`, and diffs against an optional `baseline_sarif` | Deterministic CI gate (`passed`, `exit_code`, `new_findings`) |
| `calc_pcb_impedance_ipc2152` | Hammerstad-Jensen microstrip & IPC-2141A stripline single-ended/differential impedance + IPC-2152 trace width, temperature rise & DC voltage drop | `z0_ohm`, `zdiff_ohm`, `trace_width_mil`, `trace_width_mm`, `temp_rise_c`, `v_drop_mv` |
| `scan_solana_anchor_code` | Scans Solana Rust/Anchor/Token-2022 snippets or local files against SolGuard-SARIF rules (`SOL-001`..`SOL-018`) | `severity_counts`, `rule_counts`, redacted `findings` |
| `redact_agent_secrets` | Deterministic egress redactor for Solana 64-byte keypair arrays, base58 private keys, BIP-39 mnemonics, RPC keys, OpenAI/Anthropic/AWS/GitHub/Stripe/Slack/JWT/PEM/DB URLs | `redacted_text`, `finding_count` (zero raw secrets echoed) |

---

## Quickstart (Stdio MCP, Zero Dependencies)

Clone and run directly with Python 3 (no `pip install` required):

```bash
git clone https://github.com/AnityaLab/anitya-mcp-server.git
cd anitya-mcp-server
python3 -m anitya_mcp_server
```

Or install locally as a CLI entrypoint:

```bash
python3 -m pip install --no-build-isolation --no-deps -e .
anitya-mcp --version
anitya-mcp
```

Smoke-test via stdio JSON-RPC 2.0:

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"cli","version":"0.1.0"}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  | python3 -m anitya_mcp_server
```

---

## Client Configuration

Replace `/path/to/anitya-mcp-server` with the path to your local clone (or install with `pip install -e .` and set `"command": "anitya-mcp"`, `"args": []`).

### Claude Desktop (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "anitya": {
      "command": "python3",
      "args": ["-m", "anitya_mcp_server"],
      "env": {
        "PYTHONPATH": "/path/to/anitya-mcp-server"
      }
    }
  }
}
```

### Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "anitya": {
      "command": "python3",
      "args": ["-m", "anitya_mcp_server"],
      "env": {
        "PYTHONPATH": "/path/to/anitya-mcp-server"
      }
    }
  }
}
```

### Windsurf (`~/.codeium/windsurf/mcp_config.json`)

```json
{
  "mcpServers": {
    "anitya": {
      "command": "python3",
      "args": ["-m", "anitya_mcp_server"],
      "env": {
        "PYTHONPATH": "/path/to/anitya-mcp-server"
      }
    }
  }
}
```

### Claude Code (`~/.claude.json` or `.mcp.json`)

```json
{
  "mcpServers": {
    "anitya": {
      "command": "python3",
      "args": ["-m", "anitya_mcp_server"],
      "env": {
        "PYTHONPATH": "/path/to/anitya-mcp-server"
      }
    }
  }
}
```

---

## Running Tests

```bash
python3 -m unittest discover -s tests -p "test_*.py" -v
```

---

## Related Links

- Offline Browser Tools: https://anityalab.github.io/anitya-tools/
- Pro / Batch Audits: https://anityalab.github.io/anitya-tools/pro.html
- Agent Discovery (`llms.txt`): https://anityalab.github.io/anitya-tools/llms.txt
- A2A Agent Card: https://anityalab.github.io/anitya-tools/.well-known/agent.json

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Copyright 2026 Zhiyang Guo (AnityaLab).
