"""End-to-end subprocess tests for AnityaLab MCP server over real stdin/stdout JSON-RPC 2.0."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from typing import Any, Dict, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
MCP_PKG_ROOT = REPO_ROOT


class MCPClientSession:
    def __init__(self, framing: str = "ndjson") -> None:
        self.framing = framing
        self._next_id = 1
        env = dict(os.environ)
        env["PYTHONPATH"] = str(MCP_PKG_ROOT)
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "anitya_mcp_server"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(MCP_PKG_ROOT),
            env=env,
        )

    def _send_raw(self, payload: bytes) -> None:
        assert self.proc.stdin is not None
        if self.framing == "lsp":
            header = f"Content-Length: {len(payload)}\r\n\r\n".encode("ascii")
            self.proc.stdin.write(header + payload)
        else:
            self.proc.stdin.write(payload + b"\n")
        self.proc.stdin.flush()

    def _recv_json(self) -> Dict[str, Any]:
        assert self.proc.stdout is not None
        if self.framing == "lsp":
            length = 0
            while True:
                line = self.proc.stdout.readline()
                if not line:
                    raise EOFError("Unexpected EOF reading LSP headers from MCP server")
                if line in (b"\r\n", b"\n"):
                    break
                if line.lower().startswith(b"content-length:"):
                    length = int(line.split(b":", 1)[1].strip())
            body = self.proc.stdout.read(length)
            return json.loads(body.decode("utf-8"))
        line = self.proc.stdout.readline()
        if not line:
            raise EOFError("Unexpected EOF reading NDJSON line from MCP server")
        return json.loads(line.decode("utf-8"))

    def request(self, method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1
        msg: Dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params
        self._send_raw(json.dumps(msg).encode("utf-8"))
        resp = self._recv_json()
        assert resp.get("id") == req_id, f"Mismatched JSON-RPC id: expected {req_id}, got {resp}"
        return resp

    def notify(self, method: str, params: Optional[Dict[str, Any]] = None) -> None:
        msg: Dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self._send_raw(json.dumps(msg).encode("utf-8"))

    def call_tool(self, name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        resp = self.request("tools/call", {"name": name, "arguments": arguments})
        assert "result" in resp, f"Expected JSON-RPC result, got: {resp}"
        return resp["result"]

    def close(self) -> int:
        if self.proc.stdin:
            self.proc.stdin.close()
        rc = self.proc.wait(timeout=5)
        stderr_out = self.proc.stderr.read().decode("utf-8", errors="replace") if self.proc.stderr else ""
        if self.proc.stdout:
            self.proc.stdout.close()
        if self.proc.stderr:
            self.proc.stderr.close()
        assert stderr_out == "", f"Unexpected stderr output from MCP server: {stderr_out}"
        return rc


class TestAnityaMCPE2E(unittest.TestCase):
    def setUp(self) -> None:
        self.client = MCPClientSession(framing="ndjson")
        init_resp = self.client.request(
            "initialize",
            {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "e2e-harness", "version": "1.0.0"},
            },
        )
        self.init_result = init_resp["result"]
        self.client.notify("notifications/initialized")

    def tearDown(self) -> None:
        rc = self.client.close()
        self.assertEqual(rc, 0)

    def test_01_initialize_ping_and_resources(self) -> None:
        self.assertEqual(self.init_result["protocolVersion"], "2025-03-26")
        self.assertEqual(self.init_result["serverInfo"]["name"], "anitya-mcp")
        self.assertIn("tools", self.init_result["capabilities"])
        self.assertIn("resources", self.init_result["capabilities"])

        ping = self.client.request("ping")
        self.assertEqual(ping["result"], {})

        res_list = self.client.request("resources/list")["result"]["resources"]
        uris = {r["uri"] for r in res_list}
        self.assertEqual(uris, {"anitya://catalog", "anitya://rules/solguard", "anitya://rules/docker-compose"})

        sol_res = self.client.request("resources/read", {"uri": "anitya://rules/solguard"})["result"]
        sol_data = json.loads(sol_res["contents"][0]["text"])
        self.assertEqual(sol_data["rule_count"], 18)

    def test_02_tools_list_schema(self) -> None:
        tools = self.client.request("tools/list")["result"]["tools"]
        names = [t["name"] for t in tools]
        self.assertEqual(
            names,
            [
                "audit_docker_compose",
                "validate_sarif_report",
                "calc_pcb_impedance_ipc2152",
                "scan_solana_anchor_code",
                "redact_agent_secrets",
            ],
        )
        for tool in tools:
            self.assertIn("inputSchema", tool)
            self.assertTrue(tool["annotations"]["readOnlyHint"])
            self.assertFalse(tool["annotations"]["openWorldHint"])

    def test_03_audit_docker_compose_positive_and_negative(self) -> None:
        vulnerable = (
            "services:\n"
            "  app:\n"
            "    image: myorg/app:latest\n"
            "    privileged: true\n"
            "    volumes:\n"
            "      - /var/run/docker.sock:/var/run/docker.sock\n"
            "    ports:\n"
            "      - '0.0.0.0:8080:8080'\n"
            "    environment:\n"
            "      DB_PASSWORD: password123\n"
            "  db:\n"
            "    image: postgres:16\n"
            "    ports:\n"
            "      - '5432:5432'\n"
        )
        res = self.client.call_tool("audit_docker_compose", {"compose_yaml": vulnerable})
        self.assertFalse(res["isError"])
        data = res["structuredContent"]
        self.assertEqual(data, json.loads(res["content"][0]["text"]))
        self.assertFalse(data["passed"])
        self.assertLess(data["score"], 40)
        rule_ids = {f["rule_id"] for f in data["findings"]}
        for expected in ("DCK-001", "DCK-002", "DCK-003", "DCK-005", "DCK-006", "DCK-007", "DCK-008", "DCK-009"):
            self.assertIn(expected, rule_ids)

        hardened = (
            "services:\n"
            "  db:\n"
            "    image: postgres:16.4-alpine\n"
            "    read_only: true\n"
            "    mem_limit: 512m\n"
            "    ports:\n"
            "      - '127.0.0.1:5432:5432'\n"
            "    environment:\n"
            "      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:?required}\n"
            "    networks:\n"
            "      - backend_internal\n"
            "networks:\n"
            "  backend_internal:\n"
            "    internal: true\n"
        )
        res_ok = self.client.call_tool("audit_docker_compose", {"compose_yaml": hardened})
        self.assertFalse(res_ok["isError"])
        ok_data = res_ok["structuredContent"]
        self.assertEqual(ok_data["score"], 100)
        self.assertEqual(ok_data["grade"], "A")
        self.assertTrue(ok_data["passed"])
        self.assertEqual(ok_data["total_findings"], 0)

        # Negative input: empty string
        res_err = self.client.call_tool("audit_docker_compose", {"compose_yaml": "   "})
        self.assertTrue(res_err["isError"])

    def test_04_validate_sarif_report_positive_and_negative(self) -> None:
        base_sarif = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "SolGuard-SARIF", "rules": []}},
                    "results": [
                        {
                            "ruleId": "SOL-007",
                            "level": "warning",
                            "message": {"text": "Unchecked math"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "src/lib.rs"},
                                        "region": {"startLine": 12},
                                    }
                                }
                            ],
                        }
                    ],
                }
            ],
        }
        curr_sarif = json.loads(json.dumps(base_sarif))
        curr_sarif["runs"][0]["results"].append(
            {
                "ruleId": "SOL-001",
                "level": "error",
                "message": {"text": "Missing signer"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": "src/lib.rs"},
                            "region": {"startLine": 44},
                        }
                    }
                ],
            }
        )
        diff_res = self.client.call_tool(
            "validate_sarif_report",
            {"sarif": json.dumps(curr_sarif), "baseline_sarif": json.dumps(base_sarif)},
        )
        self.assertFalse(diff_res["isError"])
        d = diff_res["structuredContent"]
        self.assertTrue(d["schema_valid"])
        self.assertFalse(d["passed"])
        self.assertEqual(d["exit_code"], 1)
        self.assertEqual(d["new_count"], 1)
        self.assertEqual(d["existing_count"], 1)
        self.assertEqual(d["new_findings"][0]["rule_id"], "SOL-001")

        # Same baseline -> pass
        clean_res = self.client.call_tool(
            "validate_sarif_report",
            {"sarif": base_sarif, "baseline_sarif": base_sarif},
        )["structuredContent"]
        self.assertTrue(clean_res["passed"])
        self.assertEqual(clean_res["exit_code"], 0)
        self.assertEqual(clean_res["new_count"], 0)

        # Negative: broken schema
        bad_schema = self.client.call_tool(
            "validate_sarif_report",
            {"sarif": {"version": "1.0.0", "runs": []}},
        )["structuredContent"]
        self.assertFalse(bad_schema["schema_valid"])
        self.assertFalse(bad_schema["passed"])
        self.assertEqual(bad_schema["exit_code"], 2)

        # Negative: invalid JSON string
        bad_json = self.client.call_tool("validate_sarif_report", {"sarif": "{not-json"})
        self.assertTrue(bad_json["isError"])

    def test_05_calc_pcb_impedance_ipc2152_positive_and_negative(self) -> None:
        r1 = self.client.call_tool(
            "calc_pcb_impedance_ipc2152",
            {
                "topology": "microstrip",
                "trace_width": 7.0,
                "pair_spacing": 6.0,
                "dielectric_height": 4.0,
                "copper_thickness": 1.38,
                "er": 4.2,
                "current_a": 3.0,
                "temp_rise_c": 10.0,
                "copper_oz": 1.0,
                "layer": "external",
                "plane_factor": 0.72,
                "trace_length_mm": 100.0,
            },
        )
        self.assertFalse(r1["isError"])
        d1 = r1["structuredContent"]
        self.assertAlmostEqual(d1["z0_ohm"], 49.668, places=3)
        self.assertAlmostEqual(d1["zdiff_ohm"], 88.04, places=2)
        self.assertAlmostEqual(d1["trace_width_mil"], 38.749, places=3)
        self.assertAlmostEqual(d1["trace_width_mm"], 0.9842, places=4)
        self.assertAlmostEqual(d1["v_drop_mv"], 158.984, places=3)

        # Determinism check
        r2 = self.client.call_tool(
            "calc_pcb_impedance_ipc2152",
            {
                "topology": "microstrip",
                "trace_width": 7.0,
                "pair_spacing": 6.0,
                "dielectric_height": 4.0,
                "copper_thickness": 1.38,
                "er": 4.2,
                "current_a": 3.0,
                "temp_rise_c": 10.0,
                "copper_oz": 1.0,
                "layer": "external",
                "plane_factor": 0.72,
                "trace_length_mm": 100.0,
            },
        )
        self.assertEqual(r1["content"][0]["text"], r2["content"][0]["text"])

        # Stripline + given_width_mil inverse temperature rise
        r_strip = self.client.call_tool(
            "calc_pcb_impedance_ipc2152",
            {"topology": "stripline", "trace_width": 5.0, "dielectric_height": 6.0, "given_width_mil": 40.0, "current_a": 2.0},
        )
        self.assertFalse(r_strip["isError"])
        self.assertGreater(r_strip["structuredContent"]["temp_rise_c"], 0.0)

        # Negative input: er <= 1.0
        r_bad = self.client.call_tool("calc_pcb_impedance_ipc2152", {"er": 0.5})
        self.assertTrue(r_bad["isError"])

    def test_06_scan_solana_anchor_code_positive_and_negative(self) -> None:
        vuln_rs = """
use anchor_lang::prelude::*;
use anchor_spl::token_2022;

#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(init_if_needed, payer = authority, space = 8 + 64)]
    pub vault: Account<'info, VaultState>,
    pub authority: AccountInfo<'info>,
    pub system_program: Program<'info, System>,
}

pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
    let new_balance = ctx.accounts.vault.balance - amount;
    ctx.accounts.vault.balance = new_balance;
    token_2022::transfer_checked(cpi_ctx, amount, 6)?;
    Ok(())
}
"""
        res = self.client.call_tool("scan_solana_anchor_code", {"code": vuln_rs, "filename": "programs/vault/src/lib.rs"})
        self.assertFalse(res["isError"])
        d = res["structuredContent"]
        self.assertFalse(d["passed"])
        found_rules = set(d["rule_counts"].keys())
        self.assertIn("SOL-001", found_rules)
        self.assertIn("SOL-003", found_rules)
        self.assertIn("SOL-011", found_rules)
        self.assertGreaterEqual(d["severity_counts"]["error"], 2)

        safe_rs = """
use anchor_lang::prelude::*;

#[derive(Accounts)]
pub struct SafeUpdate<'info> {
    #[account(mut)]
    pub state: Account<'info, State>,
    pub authority: Signer<'info>,
}

pub fn safe_update(ctx: Context<SafeUpdate>, amount: u64) -> Result<()> {
    ctx.accounts.state.balance = ctx.accounts.state.balance.checked_add(amount).ok_or(ErrorCode::Overflow)?;
    Ok(())
}
"""
        safe_res = self.client.call_tool("scan_solana_anchor_code", {"code": safe_rs})["structuredContent"]
        self.assertTrue(safe_res["passed"])
        self.assertEqual(safe_res["severity_counts"]["error"], 0)

        # Negative: missing inputs & invalid rule ID
        self.assertTrue(self.client.call_tool("scan_solana_anchor_code", {})["isError"])
        self.assertTrue(self.client.call_tool("scan_solana_anchor_code", {"code": safe_rs, "rules": ["SOL-999"]})["isError"])

    def test_07_redact_agent_secrets_positive_and_negative(self) -> None:
        # Dynamically construct synthetic secrets so no static secret strings sit verbatim in source
        sol_arr = "[" + ", ".join(str((i * 37 + 11) % 256) for i in range(64)) + "]"
        b58_alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
        sol_b58 = "".join(b58_alphabet[(i * 7 + 3) % len(b58_alphabet)] for i in range(88))
        mnemonic = "abandon ability able about above absent absorb abstract absurd abuse access accident"
        openai_tok = "sk-proj-" + "A9b8C7d6E5f4G3h2J1k0L9m8N7p6"
        aws_key = "AKIA" + "Z9X8C7V6B5N4M3Q2"
        gh_tok = "ghp_" + "9a8b7c6d5e4f3g2h1j0k9l8m7n6p5q4r3s2t"
        jwt_tok = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzEyMyJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        db_url = "postgresql://admin:Sup3rS3cretP4ss@db.internal.example:5432/prod"

        raw_secrets = [sol_arr, sol_b58, mnemonic, openai_tok, aws_key, gh_tok, jwt_tok, db_url]
        payload_text = "\n".join(
            [
                f"keypair={sol_arr}",
                f"SOLANA_SECRET_KEY={sol_b58}",
                f"mnemonic: {mnemonic}",
                f"OPENAI_API_KEY={openai_tok}",
                f"AWS_ACCESS_KEY_ID={aws_key}",
                f"GITHUB_TOKEN={gh_tok}",
                f"Authorization: Bearer {jwt_tok}",
                f"DATABASE_URL={db_url}",
            ]
        )

        res = self.client.call_tool("redact_agent_secrets", {"text": payload_text})
        self.assertFalse(res["isError"])
        raw_resp_str = json.dumps(res)
        d = res["structuredContent"]
        self.assertTrue(d["contains_secrets"])
        self.assertEqual(d["finding_count"], 8)

        # Guarantee ZERO raw secrets echoed anywhere in MCP response
        for secret in raw_secrets:
            self.assertNotIn(secret, d["redacted_text"])
            self.assertNotIn(secret, raw_resp_str)

        # Clean prose -> 0 findings
        clean = self.client.call_tool("redact_agent_secrets", {"text": "Hello AnityaLab deterministic MCP server."})["structuredContent"]
        self.assertEqual(clean["finding_count"], 0)
        self.assertFalse(clean["contains_secrets"])

        # Negative: wrong type
        self.assertTrue(self.client.call_tool("redact_agent_secrets", {"text": 12345})["isError"])

    def test_08_error_handling_and_server_resilience(self) -> None:
        unknown = self.client.request("tools/does_not_exist")
        self.assertEqual(unknown["error"]["code"], -32601)

        # Send malformed JSON directly and ensure server returns -32700 and remains responsive
        self.client._send_raw(b"{broken-json")
        parse_err = self.client._recv_json()
        self.assertEqual(parse_err["error"]["code"], -32700)

        # Still alive after errors!
        ping = self.client.request("ping")
        self.assertEqual(ping["result"], {})


class TestAnityaMCPLspFraming(unittest.TestCase):
    def test_content_length_framing_roundtrip(self) -> None:
        client = MCPClientSession(framing="lsp")
        try:
            init = client.request("initialize", {"protocolVersion": "2025-03-26", "capabilities": {}})
            self.assertEqual(init["result"]["serverInfo"]["name"], "anitya-mcp")
            tools = client.request("tools/list")["result"]["tools"]
            self.assertEqual(len(tools), 5)
        finally:
            self.assertEqual(client.close(), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
