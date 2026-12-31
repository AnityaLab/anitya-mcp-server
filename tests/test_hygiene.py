"""Static hygiene, zero-dependency, zero-network, schema, and privacy-leak verification suite."""

from __future__ import annotations

import ast
import json
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
MCP_SRC = REPO_ROOT / "anitya_mcp_server"

# Python 3.9-compatible stdlib allowlist (strictly offline stdlib modules only)
ALLOWED_STDLIB = frozenset({
    "__future__",
    "argparse",
    "collections",
    "dataclasses",
    "decimal",
    "hashlib",
    "json",
    "math",
    "os",
    "pathlib",
    "re",
    "sys",
    "typing",
})

FORBIDDEN_NETWORK_MODULES = frozenset({
    "urllib",
    "urllib3",
    "http",
    "socket",
    "ssl",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
    "xmlrpc",
    "subprocess",
})

# Constructed dynamically so no sensitive literal appears verbatim in this test file
BANNED_PRIVACY_PATTERNS = (
    ("host_user_path", re.compile(r"/" + "Users" + r"/" + "anitya", re.IGNORECASE)),
    ("banned_brand_alias", re.compile("Anthem" + "9", re.IGNORECASE)),
    ("cn_real_name", re.compile("\u90ed\u5fd7\u6d0b")),
    ("cn_mobile_phone", re.compile(r"(?<![0-9A-Za-z_.-])(?:\+?86[\s-]?)?1[3-9]\d{9}(?![0-9A-Za-z_.-])")),
)

SCAN_EXTENSIONS = frozenset({".py", ".js", ".mjs", ".json", ".jsonc", ".toml", ".md", ".txt", ".yml", ".yaml"})


class TestStaticHygiene(unittest.TestCase):
    def test_01_mcp_server_zero_external_imports_and_zero_network(self) -> None:
        py_files = sorted(MCP_SRC.rglob("*.py"))
        self.assertGreaterEqual(len(py_files), 8)
        for py_file in py_files:
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, FORBIDDEN_NETWORK_MODULES, f"Forbidden import {top} in {py_file}")
                        self.assertIn(top, ALLOWED_STDLIB | {"anitya_mcp_server"}, f"Non-stdlib import {top} in {py_file}")
                elif isinstance(node, ast.ImportFrom):
                    if node.level > 0:
                        continue
                    top = (node.module or "").split(".")[0]
                    self.assertNotIn(top, FORBIDDEN_NETWORK_MODULES, f"Forbidden import {top} in {py_file}")
                    self.assertIn(top, ALLOWED_STDLIB | {"anitya_mcp_server"}, f"Non-stdlib import {top} in {py_file}")

    def test_02_server_manifest_valid_json(self) -> None:
        manifest_path = REPO_ROOT / "server.json"
        self.assertTrue(manifest_path.is_file(), "Missing server.json")
        parsed = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertIsInstance(parsed, dict)
        self.assertEqual(parsed["repository"]["url"], "https://github.com/AnityaLab/anitya-mcp-server")
        self.assertEqual(parsed["packages"][0]["transport"]["type"], "stdio")

    def test_03_zero_privacy_leaks_across_repo(self) -> None:
        files_checked = 0
        violations = []
        for path in sorted(REPO_ROOT.rglob("*")):
            if not path.is_file():
                continue
            if "__pycache__" in path.parts or ".git" in path.parts:
                continue
            if path.suffix.lower() not in SCAN_EXTENSIONS:
                continue
            files_checked += 1
            text = path.read_text(encoding="utf-8", errors="replace")
            for label, pattern in BANNED_PRIVACY_PATTERNS:
                m = pattern.search(text)
                if m:
                    violations.append(f"{path.relative_to(REPO_ROOT)}: matched {label}")
        self.assertGreaterEqual(files_checked, 12)
        self.assertEqual(violations, [], f"Privacy hygiene violations detected: {violations}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
