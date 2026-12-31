"""Deterministic Docker Compose security auditor (zero external dependencies)."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

SENSITIVE_DB_PORTS: Dict[int, str] = {
    5432: "PostgreSQL",
    3306: "MySQL/MariaDB",
    6379: "Redis/Valkey",
    27017: "MongoDB",
    9200: "Elasticsearch/OpenSearch",
    9300: "Elasticsearch Transport",
    5672: "RabbitMQ",
    11211: "Memcached",
    2375: "Docker Unencrypted API",
    2379: "etcd",
}

DANGEROUS_CAPS = frozenset({"SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "ALL"})

SECRET_KEY_RE = re.compile(
    r"(?:^|_)(?:PASSWORD|PASSWD|PASS|PWD|SECRET|TOKEN|API_KEY|APIKEY|PRIVATE_KEY|"
    r"ACCESS_KEY|AUTH_TOKEN|JWT_SECRET|SIGNING_KEY|ENCRYPTION_KEY|CLIENT_SECRET|"
    r"MASTER_KEY|ROOT_PASSWORD)(?:$|_)",
    re.IGNORECASE,
)
BOOLEAN_OR_CONFIG_KEY_RE = re.compile(
    r"(?:^|_)(?:ENABLED|DISABLED|REQUIRED|MODE|TYPE|HEADER|PREFIX|PATH|FILE|DIR|"
    r"TIMEOUT|TTL|EXPIRY|ALGORITHM|ALG|METHOD|ISSUER|AUDIENCE|PORT|HOST|USER|"
    r"USERNAME|NAME|DRIVER|STRATEGY)$",
    re.IGNORECASE,
)
WEAK_SECRET_VALUES = frozenset({
    "password", "passwd", "pass", "admin", "root", "postgres", "mysql", "redis",
    "mongo", "mongodb", "rabbit", "guest", "secret", "changeme", "change_me",
    "default", "test", "testing", "dev", "development", "1234", "12345", "123456",
    "12345678", "qwerty", "letmein", "welcome", "example", "toor", "supersecret",
    "mysecretpassword", "password123", "admin123", "difyai123456",
})
HIGH_RISK_VALUE_PREFIX_RE = re.compile(
    r"^(?:sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{12,}|"
    r"ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)"
)
BACKEND_IMAGE_RE = re.compile(
    r"\b(?:postgres|postgresql|postgis|mysql|mariadb|percona|redis|valkey|keydb|"
    r"mongo|mongodb|elasticsearch|opensearch|rabbitmq|memcached|clickhouse|"
    r"cassandra|cockroachdb|timescaledb)\b",
    re.IGNORECASE,
)
BACKEND_SERVICE_NAME_RE = re.compile(
    r"(?:^|[-_])(?:db|database|postgres|pg|mysql|mariadb|redis|valkey|mongo|cache|"
    r"broker|rabbit|rabbitmq|elastic|elasticsearch|opensearch|memcached|queue)(?:$|[-_])",
    re.IGNORECASE,
)

SEVERITY_PENALTIES: Dict[str, int] = {
    "critical": 20,
    "high": 15,
    "medium": 8,
    "low": 4,
}


def _strip_inline_comment(text: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(text):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single and (idx == 0 or text[idx - 1] != "\\"):
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or text[idx - 1].isspace():
                return text[:idx].rstrip()
    return text


def _unquote(raw: str) -> str:
    s = raw.strip()
    if len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] == "'" and s[-1] == "'")):
        return s[1:-1]
    return s


def _parse_short_port(raw_value: str) -> Optional[Dict[str, Any]]:
    cleaned = re.sub(r"/(?:tcp|udp|sctp)$", "", raw_value.strip(), flags=re.IGNORECASE)
    if not cleaned:
        return None
    m_v6 = re.match(r"^(\[[^\]]+\]):([^:]+):([^:]+)$", cleaned)
    if m_v6:
        try:
            return {
                "host_ip": m_v6.group(1),
                "host_port": int(m_v6.group(2).split("-")[0]),
                "container_port": int(m_v6.group(3).split("-")[0]),
            }
        except ValueError:
            return None
    parts = cleaned.split(":")
    try:
        if len(parts) == 3:
            return {
                "host_ip": parts[0],
                "host_port": int(parts[1].split("-")[0]),
                "container_port": int(parts[2].split("-")[0]),
            }
        if len(parts) == 2:
            return {
                "host_ip": "",
                "host_port": int(parts[0].split("-")[0]),
                "container_port": int(parts[1].split("-")[0]),
            }
        if len(parts) == 1 and parts[0].isdigit():
            p = int(parts[0])
            return {"host_ip": "", "host_port": p, "container_port": p}
    except ValueError:
        return None
    return None


def _inspect_env_secret(key: str, raw_val: str) -> Optional[Tuple[str, str]]:
    k = key.strip()
    val = _unquote(raw_val)

    if HIGH_RISK_VALUE_PREFIX_RE.match(val):
        return (
            "critical",
            f"Environment variable '{k}' contains a hardcoded high-risk API credential literal.",
        )

    if not SECRET_KEY_RE.search(k) or BOOLEAN_OR_CONFIG_KEY_RE.search(k):
        return None
    if not val:
        return None

    m_interp = re.match(
        r"^\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:-|-)([^}]*)|(?::\?|\?)[^}]*)?\}$",
        val,
    )
    if m_interp:
        default_op = m_interp.group(2)
        default_val = (m_interp.group(3) or "").strip()
        if not default_op or not default_val:
            return None
        if default_val.lower() in WEAK_SECRET_VALUES or len(default_val) < 12:
            return (
                "critical",
                f"Weak hardcoded fallback secret in '{k}' (use '${{{m_interp.group(1)}:?required}}' or Docker secrets).",
            )
        return (
            "high",
            f"Hardcoded fallback secret in '{k}' inside Compose YAML (use '${{{m_interp.group(1)}:?required}}').",
        )

    if re.match(r"^\$[A-Za-z_][A-Za-z0-9_]*$", val):
        return None
    if re.match(r"^/run/secrets/[A-Za-z0-9._-]+$", val):
        return None
    if val.lower() in {"true", "false", "yes", "no", "0", "1"}:
        return None

    if val.lower() in WEAK_SECRET_VALUES or len(val) < 10:
        return (
            "critical",
            f"Weak hardcoded default password/secret for '{k}' in Compose YAML.",
        )
    return (
        "high",
        f"Hardcoded plaintext secret for '{k}' in Compose YAML.",
    )


def _parse_compose(text: str) -> Tuple[Dict[str, Dict[str, Any]], List[Dict[str, Any]]]:
    lines = text.splitlines()
    networks: Dict[str, Dict[str, Any]] = {}
    services: List[Dict[str, Any]] = []

    top_section: Optional[str] = None
    cur_net: Optional[str] = None
    cur_net_indent = -1

    cur_svc: Optional[Dict[str, Any]] = None
    svc_indent = -1
    cur_prop: Optional[str] = None
    prop_indent = -1
    deploy_indent = -1
    resources_indent = -1
    limits_indent = -1
    cur_port_item: Optional[Dict[str, Any]] = None
    cur_vol_item: Optional[Dict[str, Any]] = None

    def flush_items() -> None:
        nonlocal cur_port_item, cur_vol_item
        if cur_svc is not None and cur_port_item is not None:
            cur_svc["long_ports"].append(cur_port_item)
            cur_port_item = None
        if cur_svc is not None and cur_vol_item is not None:
            cur_svc["long_volumes"].append(cur_vol_item)
            cur_vol_item = None

    for idx, raw_line in enumerate(lines):
        line_no = idx + 1
        clean = _strip_inline_comment(raw_line)
        trimmed = clean.strip()
        if not trimmed:
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if indent == 0:
            flush_items()
            m_top = re.match(r"^([A-Za-z0-9_-]+)\s*:", trimmed)
            top_section = m_top.group(1) if m_top else None
            cur_net = None
            cur_net_indent = -1
            cur_svc = None
            svc_indent = -1
            cur_prop = None
            prop_indent = -1
            deploy_indent = resources_indent = limits_indent = -1
            continue

        if top_section == "networks":
            if cur_net_indent == -1 or indent <= cur_net_indent:
                m_net = re.match(r"^([A-Za-z0-9._-]+)\s*:\s*(.*)$", trimmed)
                if m_net:
                    cur_net_indent = indent
                    cur_net = m_net.group(1)
                    inline_internal = bool(re.search(r"\binternal\s*:\s*true\b", m_net.group(2), re.IGNORECASE))
                    networks[cur_net] = {"internal": inline_internal, "line": line_no}
            elif cur_net and indent > cur_net_indent:
                if re.match(r"^internal\s*:\s*true\b", trimmed, re.IGNORECASE):
                    networks[cur_net]["internal"] = True
            continue

        if top_section != "services":
            continue

        if svc_indent == -1 or indent <= svc_indent:
            flush_items()
            m_svc = re.match(r"^([A-Za-z0-9._-]+)\s*:\s*$", trimmed)
            if m_svc:
                svc_indent = indent
                cur_svc = {
                    "name": m_svc.group(1),
                    "line": line_no,
                    "image": None,
                    "ports": [],
                    "long_ports": [],
                    "privileged": None,
                    "volumes": [],
                    "long_volumes": [],
                    "cap_add": [],
                    "environment": [],
                    "networks": [],
                    "has_mem_limit": False,
                    "read_only": False,
                }
                services.append(cur_svc)
                cur_prop = None
                prop_indent = -1
                deploy_indent = resources_indent = limits_indent = -1
            continue

        if cur_svc is None:
            continue

        if deploy_indent != -1 and indent <= deploy_indent:
            deploy_indent = resources_indent = limits_indent = -1
        elif resources_indent != -1 and indent <= resources_indent:
            resources_indent = limits_indent = -1
        elif limits_indent != -1 and indent <= limits_indent:
            limits_indent = -1

        if prop_indent == -1 or indent <= prop_indent:
            flush_items()
            m_prop = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$", trimmed)
            if not m_prop:
                continue
            cur_prop = m_prop.group(1)
            prop_indent = indent
            val_str = m_prop.group(2).strip()

            if cur_prop == "image" and val_str:
                cur_svc["image"] = {"value": _unquote(val_str), "line": line_no}
            elif cur_prop == "privileged" and val_str:
                cur_svc["privileged"] = {"value": _unquote(val_str).lower(), "line": line_no}
            elif cur_prop == "read_only" and val_str:
                cur_svc["read_only"] = _unquote(val_str).lower() == "true"
            elif cur_prop == "mem_limit" and val_str:
                cur_svc["has_mem_limit"] = True
            elif cur_prop == "deploy":
                deploy_indent = indent
            elif cur_prop in {"cap_add", "networks", "ports"} and val_str.startswith("[") and val_str.endswith("]"):
                inner = val_str[1:-1]
                for tok in inner.split(","):
                    item = _unquote(tok).strip()
                    if not item:
                        continue
                    if cur_prop == "cap_add":
                        cur_svc["cap_add"].append({"value": item, "line": line_no})
                    elif cur_prop == "networks":
                        cur_svc["networks"].append(item)
                    elif cur_prop == "ports":
                        cur_svc["ports"].append({"value": item, "line": line_no})
            continue

        # Nested inside service property
        if cur_prop == "ports":
            m_list = re.match(r"^-\s*(.*)$", trimmed)
            if m_list:
                flush_items()
                rest = m_list.group(1).strip()
                m_kv = re.match(r"^([A-Za-z0-9_]+)\s*:\s*(.*)$", rest)
                if m_kv:
                    cur_port_item = {"start_line": line_no, "fields": {m_kv.group(1): {"value": _unquote(m_kv.group(2)), "line": line_no}}}
                elif rest:
                    cur_svc["ports"].append({"value": _unquote(rest), "line": line_no})
            elif cur_port_item is not None:
                m_kv = re.match(r"^([A-Za-z0-9_]+)\s*:\s*(.*)$", trimmed)
                if m_kv:
                    cur_port_item["fields"][m_kv.group(1)] = {"value": _unquote(m_kv.group(2)), "line": line_no}
        elif cur_prop == "volumes":
            m_list = re.match(r"^-\s*(.*)$", trimmed)
            if m_list:
                flush_items()
                rest = m_list.group(1).strip()
                m_kv = re.match(r"^([A-Za-z0-9_]+)\s*:\s*(.*)$", rest)
                if m_kv:
                    cur_vol_item = {"start_line": line_no, "fields": {m_kv.group(1): {"value": _unquote(m_kv.group(2)), "line": line_no}}}
                elif rest:
                    cur_svc["volumes"].append({"value": _unquote(rest), "line": line_no})
            elif cur_vol_item is not None:
                m_kv = re.match(r"^([A-Za-z0-9_]+)\s*:\s*(.*)$", trimmed)
                if m_kv:
                    cur_vol_item["fields"][m_kv.group(1)] = {"value": _unquote(m_kv.group(2)), "line": line_no}
        elif cur_prop == "cap_add":
            m_list = re.match(r"^-\s*(.+)$", trimmed)
            if m_list:
                cur_svc["cap_add"].append({"value": _unquote(m_list.group(1)), "line": line_no})
        elif cur_prop == "environment":
            m_list = re.match(r"^-\s*(.+)$", trimmed)
            if m_list:
                entry = _unquote(m_list.group(1))
                if "=" in entry:
                    k, v = entry.split("=", 1)
                    cur_svc["environment"].append({"key": k.strip(), "value": v.strip(), "line": line_no})
            else:
                m_map = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.*)$", trimmed)
                if m_map:
                    cur_svc["environment"].append({"key": m_map.group(1).strip(), "value": m_map.group(2).strip(), "line": line_no})
        elif cur_prop == "networks":
            m_list = re.match(r"^-\s*(.+)$", trimmed)
            if m_list:
                cur_svc["networks"].append(_unquote(m_list.group(1)))
            else:
                m_map = re.match(r"^([A-Za-z0-9._-]+)\s*:", trimmed)
                if m_map and (indent == prop_indent + 2 or not cur_svc["networks"]):
                    cur_svc["networks"].append(m_map.group(1))
        elif cur_prop == "deploy":
            if re.match(r"^resources\s*:", trimmed, re.IGNORECASE):
                resources_indent = indent
            elif resources_indent != -1 and indent > resources_indent and re.match(r"^limits\s*:", trimmed, re.IGNORECASE):
                limits_indent = indent
            elif limits_indent != -1 and indent > limits_indent and re.match(r"^memory\s*:\s*\S+", trimmed, re.IGNORECASE):
                cur_svc["has_mem_limit"] = True

    flush_items()
    return networks, services


def audit_docker_compose(compose_yaml: str, check_read_only: bool = True) -> Dict[str, Any]:
    """Audit a docker-compose.yml string and return a 0-100 score + structured findings."""
    if not isinstance(compose_yaml, str) or not compose_yaml.strip():
        raise ValueError("compose_yaml must be a non-empty YAML string.")

    networks, services = _parse_compose(compose_yaml)
    findings: List[Dict[str, Any]] = []

    def add(rule_id: str, severity: str, service: str, line: int, message: str, remediation: str) -> None:
        findings.append({
            "rule_id": rule_id,
            "severity": severity,
            "service": service,
            "line": line,
            "message": message,
            "remediation": remediation,
        })

    for svc in services:
        name = svc["name"]
        exposes_sensitive_db_port = False

        # DCK-001 / DCK-001B: UFW 0.0.0.0 bypass & sensitive DB ports
        for p in svc["ports"]:
            parsed = _parse_short_port(p["value"])
            if not parsed:
                continue
            host_ip = parsed["host_ip"].strip()
            is_loopback = host_ip in {"127.0.0.1", "::1", "[::1]", "localhost"}
            cport = parsed["container_port"]
            hport = parsed["host_port"]
            matched_port = cport if cport in SENSITIVE_DB_PORTS else (hport if hport in SENSITIVE_DB_PORTS else None)

            if matched_port is not None:
                exposes_sensitive_db_port = True
                if not is_loopback:
                    db_name = SENSITIVE_DB_PORTS[matched_port]
                    bind_desc = host_ip or "0.0.0.0 (unqualified host port)"
                    add(
                        "DCK-001",
                        "critical",
                        name,
                        p["line"],
                        f"{db_name} port {matched_port} is bound to {bind_desc}; Docker iptables DNAT rules bypass UFW/firewalld.",
                        f"Bind strictly to '127.0.0.1:{hport}:{cport}' or remove 'ports:' and use an internal Docker network.",
                    )
            elif not is_loopback and host_ip in {"0.0.0.0", "::", "[::]"}:
                add(
                    "DCK-001B",
                    "medium",
                    name,
                    p["line"],
                    f"Port '{p['value']}' explicitly binds to {host_ip}, bypassing host UFW/firewalld rules.",
                    f"Bind to '127.0.0.1:{hport}:{cport}' if fronted by a reverse proxy.",
                )

        for lp in svc["long_ports"]:
            fields = lp["fields"]
            try:
                tport = int(fields["target"]["value"]) if "target" in fields else -1
            except ValueError:
                tport = -1
            try:
                pport = int(fields["published"]["value"]) if "published" in fields else -1
            except ValueError:
                pport = -1
            matched_port = tport if tport in SENSITIVE_DB_PORTS else (pport if pport in SENSITIVE_DB_PORTS else None)
            if matched_port is not None:
                exposes_sensitive_db_port = True
                host_ip = fields["host_ip"]["value"].strip() if "host_ip" in fields else ""
                if host_ip not in {"127.0.0.1", "::1", "[::1]", "localhost"}:
                    db_name = SENSITIVE_DB_PORTS[matched_port]
                    rep_line = fields["host_ip"]["line"] if "host_ip" in fields else lp["start_line"]
                    add(
                        "DCK-001",
                        "critical",
                        name,
                        rep_line,
                        f"{db_name} port {matched_port} long-syntax mapping lacks loopback host_ip, bypassing UFW/firewalld.",
                        "Set 'host_ip: 127.0.0.1' or remove published ports and use an internal network.",
                    )

        # DCK-002: privileged: true
        if svc["privileged"] and svc["privileged"]["value"] == "true":
            add(
                "DCK-002",
                "critical",
                name,
                svc["privileged"]["line"],
                f"Service '{name}' runs with 'privileged: true', granting near-full host root access.",
                "Remove 'privileged: true' and add 'security_opt: [no-new-privileges:true]'.",
            )

        # DCK-003: /var/run/docker.sock mount
        for v in svc["volumes"]:
            if re.search(r"(?:^|/)var/run/docker\.sock\b", v["value"], re.IGNORECASE):
                add(
                    "DCK-003",
                    "critical",
                    name,
                    v["line"],
                    f"Service '{name}' mounts '/var/run/docker.sock', granting root-equivalent control over the host Docker daemon.",
                    "Remove the docker.sock mount or isolate behind a restricted read-only socket proxy.",
                )
        for lv in svc["long_volumes"]:
            src = lv["fields"].get("source")
            if src and re.search(r"(?:^|/)var/run/docker\.sock\b", src["value"], re.IGNORECASE):
                add(
                    "DCK-003",
                    "critical",
                    name,
                    src["line"],
                    f"Service '{name}' mounts '/var/run/docker.sock' via long-syntax volume.",
                    "Remove the docker.sock bind mount or use a least-privilege socket proxy.",
                )

        # DCK-004: dangerous cap_add
        for cap in svc["cap_add"]:
            norm = cap["value"].upper().removeprefix("CAP_") if hasattr(str, "removeprefix") else re.sub(r"^CAP_", "", cap["value"].upper())
            if norm in DANGEROUS_CAPS:
                add(
                    "DCK-004",
                    "high",
                    name,
                    cap["line"],
                    f"Service '{name}' adds dangerous Linux capability '{cap['value']}'.",
                    "Drop all capabilities with 'cap_drop: [ALL]' and avoid SYS_ADMIN, NET_ADMIN, SYS_PTRACE, or ALL.",
                )

        # DCK-005: hardcoded secrets
        for env in svc["environment"]:
            verdict = _inspect_env_secret(env["key"], env["value"])
            if verdict is not None:
                sev, reason = verdict
                add(
                    "DCK-005",
                    sev,
                    name,
                    env["line"],
                    reason,
                    "Inject secrets via Docker secrets (/run/secrets/...) or required env reference '${VAR:?required}'.",
                )

        # DCK-006: missing internal: true network for backend services
        img_val = svc["image"]["value"] if svc["image"] else ""
        is_backend = (
            exposes_sensitive_db_port
            or bool(BACKEND_IMAGE_RE.search(img_val))
            or bool(BACKEND_SERVICE_NAME_RE.search(name))
        )
        if is_backend:
            has_internal = any(networks.get(n, {}).get("internal", False) for n in svc["networks"])
            if not has_internal:
                add(
                    "DCK-006",
                    "medium",
                    name,
                    svc["line"],
                    f"Backend data/cache service '{name}' is not attached to an 'internal: true' Docker network.",
                    "Define a top-level network with 'internal: true' and attach this service to it.",
                )

        # DCK-007: missing memory limit
        if not svc["has_mem_limit"]:
            add(
                "DCK-007",
                "medium",
                name,
                svc["line"],
                f"Service '{name}' defines no memory limit ('mem_limit' or 'deploy.resources.limits.memory').",
                "Set 'mem_limit: 512m' or 'deploy.resources.limits.memory: 512M'.",
            )

        # DCK-008: missing read_only: true root filesystem
        if check_read_only and not svc["read_only"]:
            add(
                "DCK-008",
                "low",
                name,
                svc["line"],
                f"Service '{name}' does not set 'read_only: true' for its container root filesystem.",
                "Set 'read_only: true' and mount writable paths via 'tmpfs:' or named volumes.",
            )

        # DCK-009: unpinned :latest / untagged image
        if svc["image"]:
            img = svc["image"]["value"].strip()
            has_digest = bool(re.search(r"@sha256:[a-f0-9]{16,}", img, re.IGNORECASE))
            after_slash = img.rsplit("/", 1)[-1]
            tag = after_slash.split(":", 1)[1] if ":" in after_slash else ""
            is_var_ref = bool(re.match(r"^\$\{?[A-Za-z0-9_:-]+\}?$", img)) or "${" in tag or "$" in tag
            if not has_digest and not is_var_ref and tag in {"", "latest"}:
                add(
                    "DCK-009",
                    "low",
                    name,
                    svc["image"]["line"],
                    f"Image '{img}' uses mutable ':latest' or omits an explicit version tag.",
                    "Pin to an explicit version tag (e.g. 'postgres:16.4-alpine') or immutable '@sha256:...' digest.",
                )

    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    penalty = 0
    for f in findings:
        sev = f["severity"]
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
        penalty += SEVERITY_PENALTIES.get(sev, 4)

    score = max(0, min(100, 100 - penalty))
    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"

    return {
        "score": score,
        "grade": grade,
        "services_analyzed": len(services),
        "internal_networks_defined": sum(1 for n in networks.values() if n.get("internal")),
        "total_findings": len(findings),
        "severity_counts": severity_counts,
        "passed": severity_counts["critical"] == 0 and severity_counts["high"] == 0,
        "findings": findings,
    }
