"""Zero-dependency Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio.

Supports:
- initialize / notifications/initialized / notifications/cancelled / ping
- tools/list / tools/call (5 deterministic offline engineering & security tools)
- resources/list / resources/read (static tool & rule catalogs)
- Both standard newline-delimited JSON-RPC 2.0 (official MCP stdio) and Content-Length framing.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, BinaryIO, Callable, Dict, List, Optional, Tuple

from anitya_mcp_server import __info_uri__, __tool_name__, __version__
from anitya_mcp_server._solguard.rules import RULES as SOLGUARD_RULES
from anitya_mcp_server.tools_docker import audit_docker_compose
from anitya_mcp_server.tools_pcb import calc_pcb_impedance_ipc2152
from anitya_mcp_server.tools_redact import redact_agent_secrets
from anitya_mcp_server.tools_sarif import validate_sarif_report
from anitya_mcp_server.tools_solguard import scan_solana_anchor_code

SUPPORTED_PROTOCOL_VERSIONS = (
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
)
DEFAULT_PROTOCOL_VERSION = "2025-03-26"

READONLY_ANNOTATIONS = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}

TOOL_DEFINITIONS: List[Dict[str, Any]] = [
    {
        "name": "audit_docker_compose",
        "description": (
            "Audit a docker-compose.yml string for UFW 0.0.0.0 bypass, docker.sock mounts, "
            "privileged containers, dangerous capabilities, hardcoded secrets, and missing "
            "mem_limit/read_only/internal networks. Returns 0-100 score and structured findings."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "compose_yaml": {
                    "type": "string",
                    "description": "Full text contents of a docker-compose.yml file.",
                },
                "check_read_only": {
                    "type": "boolean",
                    "default": True,
                    "description": "Whether to flag services missing 'read_only: true'.",
                },
            },
            "required": ["compose_yaml"],
            "additionalProperties": False,
        },
        "annotations": READONLY_ANNOTATIONS,
    },
    {
        "name": "validate_sarif_report",
        "description": (
            "Validate a SARIF 2.1.0 JSON report, count findings by level and ruleId, and "
            "optionally diff against a baseline SARIF report for a deterministic CI pass/fail gate."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "sarif": {
                    "oneOf": [{"type": "string"}, {"type": "object"}],
                    "description": "SARIF 2.1.0 JSON string or parsed JSON object.",
                },
                "baseline_sarif": {
                    "oneOf": [{"type": "string"}, {"type": "object"}],
                    "description": "Optional baseline SARIF 2.1.0 JSON string or object for regression diffing.",
                },
                "fail_on_new": {
                    "type": "string",
                    "enum": ["error", "warning", "note", "none"],
                    "default": "error",
                    "description": "Minimum severity level of new findings that fails the CI gate.",
                },
                "max_warnings": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Optional maximum allowed count of new warning findings.",
                },
                "strict": {
                    "type": "boolean",
                    "default": True,
                    "description": "Fail immediately (exit_code=2) if SARIF 2.1.0 structural schema validation fails.",
                },
            },
            "required": ["sarif"],
            "additionalProperties": False,
        },
        "annotations": READONLY_ANNOTATIONS,
    },
    {
        "name": "calc_pcb_impedance_ipc2152",
        "description": (
            "Deterministic Hammerstad-Jensen microstrip / IPC-2141A stripline single-ended and "
            "differential impedance solver plus IPC-2152 trace width, temperature rise, and DC voltage drop calculator."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["both", "impedance", "ipc2152"],
                    "default": "both",
                },
                "topology": {
                    "type": "string",
                    "enum": ["microstrip", "stripline"],
                    "default": "microstrip",
                },
                "unit": {
                    "type": "string",
                    "enum": ["mil", "mm"],
                    "default": "mil",
                },
                "trace_width": {"type": "number", "exclusiveMinimum": 0, "default": 7.0},
                "pair_spacing": {"type": "number", "exclusiveMinimum": 0, "default": 6.0},
                "dielectric_height": {"type": "number", "exclusiveMinimum": 0, "default": 4.0},
                "copper_thickness": {"type": "number", "exclusiveMinimum": 0, "default": 1.38},
                "er": {"type": "number", "exclusiveMinimum": 1.0, "maximum": 30.0, "default": 4.2},
                "current_a": {"type": "number", "exclusiveMinimum": 0, "default": 3.0},
                "temp_rise_c": {"type": "number", "exclusiveMinimum": 0, "default": 10.0},
                "copper_oz": {"type": "number", "exclusiveMinimum": 0, "default": 1.0},
                "layer": {"type": "string", "enum": ["external", "internal"], "default": "external"},
                "plane_factor": {"type": "number", "exclusiveMinimum": 0, "default": 0.72},
                "trace_length_mm": {"type": "number", "exclusiveMinimum": 0, "default": 100.0},
                "ambient_temp_c": {"type": "number", "default": 25.0},
                "given_width_mil": {"type": "number", "exclusiveMinimum": 0},
            },
            "additionalProperties": False,
        },
        "annotations": READONLY_ANNOTATIONS,
    },
    {
        "name": "scan_solana_anchor_code",
        "description": (
            "Scan a Solana Rust/Anchor source snippet or local file against SolGuard-SARIF "
            "deterministic security rules (SOL-001..SOL-018, covering Anchor, Token-2022, and secret leaks)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {
                    "type": "string",
                    "description": "Rust/Anchor source code snippet to analyze.",
                },
                "file_path": {
                    "type": "string",
                    "description": "Optional local path to a .rs file or directory (used if 'code' is omitted).",
                },
                "filename": {
                    "type": "string",
                    "default": "lib.rs",
                    "description": "Logical filename when scanning an inline 'code' snippet.",
                },
                "rules": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional subset of SolGuard rule IDs (e.g. ['SOL-001', 'SOL-013']).",
                },
                "include_tests": {
                    "type": "boolean",
                    "default": False,
                    "description": "Include #[cfg(test)] blocks / test directories in scan.",
                },
            },
            "additionalProperties": False,
        },
        "annotations": READONLY_ANNOTATIONS,
    },
    {
        "name": "redact_agent_secrets",
        "description": (
            "Deterministic secret egress redactor for Solana 64-byte keypair arrays, base58 private keys, "
            "BIP-39 mnemonics, RPC API keys, OpenAI/Anthropic/AWS/GitHub/Stripe/Slack/JWT tokens, "
            "PEM private keys, and DB connection URLs. Zero raw secrets echoed."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {
                    "type": "string",
                    "description": "Raw text, logs, or prompt payload to redact before egress.",
                },
            },
            "required": ["text"],
            "additionalProperties": False,
        },
        "annotations": READONLY_ANNOTATIONS,
    },
]

TOOL_HANDLERS: Dict[str, Callable[..., Dict[str, Any]]] = {
    "audit_docker_compose": audit_docker_compose,
    "validate_sarif_report": validate_sarif_report,
    "calc_pcb_impedance_ipc2152": calc_pcb_impedance_ipc2152,
    "scan_solana_anchor_code": scan_solana_anchor_code,
    "redact_agent_secrets": redact_agent_secrets,
}

DOCKER_RULES_CATALOG = [
    {"id": "DCK-001", "severity": "critical", "summary": "Sensitive DB/cache port exposed on 0.0.0.0 (UFW bypass)"},
    {"id": "DCK-001B", "severity": "medium", "summary": "Port explicitly bound to 0.0.0.0 (UFW bypass)"},
    {"id": "DCK-002", "severity": "critical", "summary": "Container runs with privileged: true"},
    {"id": "DCK-003", "severity": "critical", "summary": "Host /var/run/docker.sock mounted into container"},
    {"id": "DCK-004", "severity": "high", "summary": "Dangerous Linux capability in cap_add (SYS_ADMIN/NET_ADMIN/SYS_PTRACE/ALL)"},
    {"id": "DCK-005", "severity": "critical", "summary": "Hardcoded plaintext secret or weak default password in environment"},
    {"id": "DCK-006", "severity": "medium", "summary": "Backend DB/cache service missing internal: true network isolation"},
    {"id": "DCK-007", "severity": "medium", "summary": "Service missing mem_limit or deploy.resources.limits.memory"},
    {"id": "DCK-008", "severity": "low", "summary": "Service missing read_only: true root filesystem"},
    {"id": "DCK-009", "severity": "low", "summary": "Image uses mutable :latest tag or omits version tag"},
]

RESOURCES: List[Dict[str, Any]] = [
    {
        "uri": "anitya://catalog",
        "name": "AnityaLab Deterministic Tool Catalog",
        "description": "Metadata and endpoints for AnityaLab local MCP tools and x402 API.",
        "mimeType": "application/json",
    },
    {
        "uri": "anitya://rules/solguard",
        "name": "SolGuard-SARIF Rules (SOL-001..SOL-018)",
        "description": "Complete rule metadata for Solana/Anchor/Token-2022/Secrets static checks.",
        "mimeType": "application/json",
    },
    {
        "uri": "anitya://rules/docker-compose",
        "name": "Docker Compose Audit Rules (DCK-001..DCK-009)",
        "description": "Complete rule metadata for deterministic Docker Compose security audits.",
        "mimeType": "application/json",
    },
]


def _read_resource(uri: str) -> Dict[str, Any]:
    if uri == "anitya://catalog":
        payload = {
            "provider": "AnityaLab",
            "maintainer": "Zhiyang Guo",
            "website": "https://anitya.fun",
            "web_tools": "https://anityalab.github.io/anitya-tools/",
            "repository": __info_uri__,
            "version": __version__,
            "tools": [t["name"] for t in TOOL_DEFINITIONS],
        }
    elif uri == "anitya://rules/solguard":
        payload = {
            "rule_count": len(SOLGUARD_RULES),
            "rules": [
                {
                    "id": r.rule_id,
                    "name": r.name,
                    "category": r.category,
                    "level": r.level,
                    "cwe": r.cwe,
                    "short_description": r.short_description,
                }
                for r in SOLGUARD_RULES
            ],
        }
    elif uri == "anitya://rules/docker-compose":
        payload = {
            "rule_count": len(DOCKER_RULES_CATALOG),
            "rules": DOCKER_RULES_CATALOG,
        }
    else:
        raise KeyError(f"Unknown resource URI: {uri}")

    return {
        "contents": [
            {
                "uri": uri,
                "mimeType": "application/json",
                "text": json.dumps(payload, ensure_ascii=False, indent=2),
            }
        ]
    }


def _jsonrpc_result(req_id: Any, result: Any) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str, data: Any = None) -> Dict[str, Any]:
    err: Dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


class AnityaMCPServer:
    """Stateful MCP JSON-RPC 2.0 request dispatcher."""

    def __init__(self) -> None:
        self.initialized = False
        self.protocol_version = DEFAULT_PROTOCOL_VERSION

    def handle_message(self, msg: Any) -> Optional[Dict[str, Any]]:
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            return _jsonrpc_error(None, -32600, "Invalid Request: expected JSON-RPC 2.0 object.")

        method = msg.get("method")
        req_id = msg.get("id")
        is_notification = "id" not in msg
        params = msg.get("params")
        if params is None:
            params = {}

        if not isinstance(method, str) or not method:
            if is_notification:
                return None
            return _jsonrpc_error(req_id, -32600, "Invalid Request: 'method' must be a non-empty string.")

        # Notifications produce no response
        if method in {"notifications/initialized", "initialized", "notifications/cancelled"}:
            if method in {"notifications/initialized", "initialized"}:
                self.initialized = True
            return None

        if is_notification:
            return None

        if method == "ping":
            return _jsonrpc_result(req_id, {})

        if method == "initialize":
            if not isinstance(params, dict):
                return _jsonrpc_error(req_id, -32602, "Invalid params: expected object.")
            client_ver = params.get("protocolVersion")
            if isinstance(client_ver, str) and client_ver in SUPPORTED_PROTOCOL_VERSIONS:
                self.protocol_version = client_ver
            else:
                self.protocol_version = DEFAULT_PROTOCOL_VERSION
            return _jsonrpc_result(
                req_id,
                {
                    "protocolVersion": self.protocol_version,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"subscribe": False, "listChanged": False},
                    },
                    "serverInfo": {
                        "name": __tool_name__,
                        "version": __version__,
                    },
                    "instructions": (
                        "Deterministic offline engineering and security tools by AnityaLab: "
                        "Docker Compose auditing, SARIF 2.1.0 validation/diffing, PCB impedance & IPC-2152, "
                        "Solana/Anchor static scanning (SOL-001..SOL-018), and AI-agent secret redaction."
                    ),
                },
            )

        if method == "tools/list":
            return _jsonrpc_result(req_id, {"tools": TOOL_DEFINITIONS})

        if method == "tools/call":
            if not isinstance(params, dict):
                return _jsonrpc_error(req_id, -32602, "Invalid params: expected object.")
            tool_name = params.get("name")
            arguments = params.get("arguments")
            if arguments is None:
                arguments = {}
            if not isinstance(tool_name, str) or tool_name not in TOOL_HANDLERS:
                return _jsonrpc_error(req_id, -32602, f"Unknown tool: {tool_name!r}")
            if not isinstance(arguments, dict):
                return _jsonrpc_error(req_id, -32602, "Invalid params: 'arguments' must be a JSON object.")

            handler = TOOL_HANDLERS[tool_name]
            try:
                output = handler(**arguments)
                return _jsonrpc_result(
                    req_id,
                    {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(output, ensure_ascii=False),
                            }
                        ],
                        "structuredContent": output,
                        "isError": False,
                    },
                )
            except (TypeError, ValueError) as exc:
                err_payload = {"error": str(exc), "tool": tool_name}
                return _jsonrpc_result(
                    req_id,
                    {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(err_payload, ensure_ascii=False),
                            }
                        ],
                        "structuredContent": err_payload,
                        "isError": True,
                    },
                )
            except Exception as exc:  # pragma: no cover - defensive guard
                err_payload = {"error": f"Tool execution error: {exc}", "tool": tool_name}
                return _jsonrpc_result(
                    req_id,
                    {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(err_payload, ensure_ascii=False),
                            }
                        ],
                        "structuredContent": err_payload,
                        "isError": True,
                    },
                )

        if method == "resources/list":
            return _jsonrpc_result(req_id, {"resources": RESOURCES})

        if method == "resources/read":
            if not isinstance(params, dict) or not isinstance(params.get("uri"), str):
                return _jsonrpc_error(req_id, -32602, "Invalid params: 'uri' string required.")
            try:
                return _jsonrpc_result(req_id, _read_resource(params["uri"]))
            except KeyError as exc:
                return _jsonrpc_error(req_id, -32002, str(exc))

        return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")


def _read_framed_message(stream: BinaryIO) -> Tuple[Optional[str], Optional[bytes]]:
    """Read one JSON-RPC message in either newline-delimited or Content-Length framing.

    Returns (framing_mode, raw_json_bytes) where framing_mode is 'ndjson' or 'lsp',
    or (None, None) on clean EOF.
    """
    while True:
        line = stream.readline()
        if not line:
            return None, None
        stripped = line.strip()
        if not stripped:
            continue

        low = stripped.lower()
        if low.startswith(b"content-length:"):
            try:
                length = int(stripped.split(b":", 1)[1].strip())
            except ValueError:
                return "lsp", b""
            while True:
                hdr = stream.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = stream.read(length) if length > 0 else b""
            return "lsp", body

        return "ndjson", stripped


def _write_framed_message(stream: BinaryIO, payload: Dict[str, Any], framing: str) -> None:
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if framing == "lsp":
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stream.write(header + encoded)
    else:
        stream.write(encoded + b"\n")
    stream.flush()


def serve_stdio(
    in_stream: Optional[BinaryIO] = None,
    out_stream: Optional[BinaryIO] = None,
) -> int:
    """Run the MCP JSON-RPC 2.0 stdio event loop until EOF."""
    stdin_bin = in_stream if in_stream is not None else sys.stdin.buffer
    stdout_bin = out_stream if out_stream is not None else sys.stdout.buffer
    server = AnityaMCPServer()

    while True:
        framing, raw = _read_framed_message(stdin_bin)
        if framing is None or raw is None:
            break
        try:
            msg = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            _write_framed_message(
                stdout_bin,
                _jsonrpc_error(None, -32700, f"Parse error: {exc}"),
                framing,
            )
            continue

        response = server.handle_message(msg)
        if response is not None:
            _write_framed_message(stdout_bin, response, framing)
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="anitya-mcp",
        description="AnityaLab zero-dependency deterministic MCP server over stdio.",
    )
    parser.add_argument("--version", action="version", version=f"{__tool_name__} {__version__}")
    parser.parse_args(argv)
    return serve_stdio()


if __name__ == "__main__":
    sys.exit(main())
