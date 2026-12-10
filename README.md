# H.E.I.M.D.A.L.L. v1.0.0

**Hostile Event Investigation, MITRE Detection & Automated Log Triage**

[![Glama MCP Directory](https://img.shields.io/badge/Glama-MCP%20Directory-00b894.svg)](https://glama.ai/mcp/servers/kukrejaagirish/heimdall-soc-triage)
Listed on Glama MCP Directory: [H.E.I.M.D.A.L.L. SOC Triage MCP Server](https://glama.ai/mcp/servers/kukrejaagirish/heimdall-soc-triage)

H.E.I.M.D.A.L.L. is a zero-dependency Python SOC Alert Triage Engine, MITRE ATT&CK Threat Hunter, NIST 800-61 Incident Response Playbook Generator, and JSON-RPC 2.0 Model Context Protocol (MCP) Server.

It ingests JSONL security telemetry (SIEM, EDR, IAM, and network proxy logs), correlates multi-stage attacker activity into scored incidents by entity, maps detections to MITRE ATT&CK tactics and techniques, and generates actionable containment and eradication playbooks.

---

## Live Terminal Captures

### 1. SOC Log Triage & Baseline Comparison
![SOC Triage Summary](./docs/images/01-soc-triage-summary.svg)

### 2. MITRE ATT&CK Kill-Chain Correlation (`INC-001`)
![MITRE ATT&CK Chain](./docs/images/02-mitre-attack-chain.svg)

### 3. NIST 800-61 Incident Response Playbook
![IR Playbook Containment](./docs/images/03-ir-playbook-containment.svg)

### 4. Unit Tests & JSON-RPC 2.0 MCP Server
![MCP Server and Tests](./docs/images/04-mcp-server-tests.svg)

---

## Architecture

```
heimdall-soc-triage/
├── heimdall.py                    # Standalone CLI launcher
├── pyproject.toml                 # Package & console script metadata
├── src/heimdall/
│   ├── models.py                  # Event, Finding, Incident, Playbook dataclasses
│   ├── mitre.py                   # MITRE ATT&CK technique & tactic catalog
│   ├── detector.py                # 7 behavioural SOC detection rules + correlation
│   ├── playbook.py                # NIST 800-61 IR playbook & SLA generator
│   ├── scanner.py                 # JSONL log ingestion & triage orchestrator
│   ├── mcp_server.py              # JSON-RPC 2.0 MCP stdio server
│   └── cli.py                     # CLI entrypoint (triage, playbook, mcp)
├── samples/
│   ├── enterprise_breach_logs.jsonl
│   └── baseline_clean_logs.jsonl
├── tests/
│   └── test_heimdall.py           # 6 unit tests covering triage, MITRE, playbooks & MCP
└── docs/images/                   # Dark-mode operational terminal SVG captures
```

---

## Detection & MITRE ATT&CK Coverage

| Rule ID | Technique | Tactic | Description |
| :--- | :--- | :--- | :--- |
| `HEIMDALL-001` | `T1110.001` | Credential Access | Brute-force authentication failures followed by compromise |
| `HEIMDALL-002` | `T1078` | Initial Access | Impossible travel / multi-geo valid account anomaly |
| `HEIMDALL-003` | `T1059.001` | Execution | Obfuscated or download-cradle PowerShell execution |
| `HEIMDALL-004` | `T1003.001` | Credential Access | LSASS memory access / credential dump attempt |
| `HEIMDALL-005` | `T1548.002` | Privilege Escalation | Local or domain admin group modification |
| `HEIMDALL-006` | `T1071.001` | Command and Control | Periodic C2 HTTP/HTTPS beaconing pattern |
| `HEIMDALL-007` | `T1048` | Exfiltration | Large outbound data transfer spike |

---

## Quick Start

### 1. Run SOC Triage on Breach & Clean Logs
```bash
PYTHONPATH=src python3 heimdall.py triage samples/enterprise_breach_logs.jsonl
PYTHONPATH=src python3 heimdall.py triage samples/baseline_clean_logs.jsonl
```

Add `--json` for machine-readable incident and finding output:
```bash
PYTHONPATH=src python3 heimdall.py triage samples/enterprise_breach_logs.jsonl --json
```

### 2. Generate a NIST 800-61 Playbook
```bash
PYTHONPATH=src python3 heimdall.py playbook \
  --incident INC-001 \
  --severity CRITICAL \
  --entity FIN-WS-014 \
  --techniques T1110.001 T1078 T1059.001 T1003.001 T1548.002 T1071.001 T1048
```

### 3. Run Unit Tests
```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

---

## MCP Server (Claude Desktop / Cursor / Windsurf)

H.E.I.M.D.A.L.L. exposes three tools over JSON-RPC 2.0 (`stdio`):
- `triage_logs`: Ingest a JSONL log file, run SOC detections, and return correlated incidents.
- `map_mitre_attack`: Look up MITRE ATT&CK tactic, name, and description for a technique ID.
- `generate_ir_playbook`: Generate a NIST 800-61 incident response playbook for an incident.

Example MCP client configuration:
```json
{
  "mcpServers": {
    "heimdall-soc-triage": {
      "command": "python3",
      "args": ["/path/to/heimdall-soc-triage/heimdall.py", "mcp"],
      "env": {
        "PYTHONPATH": "/path/to/heimdall-soc-triage/src"
      }
    }
  }
}
```

---

## License

MIT License. Built by [Girish Ramesh Kukreja](https://github.com/kukrejaagirish).
