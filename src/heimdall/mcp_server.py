import json
import sys
from typing import Dict, Any
from .scanner import triage_file
from .mitre import lookup_technique
from .playbook import generate_playbook


TOOLS = [
    {
        "name": "triage_logs",
        "description": "Ingest a JSONL security log file, run SOC detections, and return correlated incidents.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
    },
    {
        "name": "map_mitre_attack",
        "description": "Look up MITRE ATT&CK tactic, name, and description for a technique ID.",
        "inputSchema": {
            "type": "object",
            "properties": {"technique_id": {"type": "string"}},
            "required": ["technique_id"],
        },
    },
    {
        "name": "generate_ir_playbook",
        "description": "Generate a NIST 800-61 incident response playbook for an incident.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "incident_id": {"type": "string"},
                "severity": {"type": "string"},
                "techniques": {"type": "array", "items": {"type": "string"}},
                "entity": {"type": "string"},
            },
            "required": ["incident_id", "severity", "techniques"],
        },
    },
]


def handle_request(req: Dict[str, Any]) -> Dict[str, Any]:
    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "serverInfo": {"name": "heimdall-soc-triage", "version": "1.0.0"},
                "capabilities": {"tools": {}},
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        if name == "triage_logs":
            data = triage_file(args["path"])
        elif name == "map_mitre_attack":
            data = lookup_technique(args["technique_id"])
        elif name == "generate_ir_playbook":
            pb = generate_playbook(
                args["incident_id"],
                args["severity"],
                args["techniques"],
                args.get("entity", "affected-asset"),
            )
            data = pb.to_dict()
        else:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown tool: {name}"}}
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"content": [{"type": "text", "text": json.dumps(data, indent=2)}]},
        }
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def serve_stdio() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        req = json.loads(line)
        resp = handle_request(req)
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
