import argparse
import json
from .scanner import triage_file
from .playbook import generate_playbook
from .mcp_server import serve_stdio


def main() -> None:
    parser = argparse.ArgumentParser(prog="heimdall", description="H.E.I.M.D.A.L.L. SOC Triage & MITRE Threat Hunter")
    sub = parser.add_subparsers(dest="command", required=True)

    p_triage = sub.add_parser("triage", help="Triage a JSONL log file")
    p_triage.add_argument("path", help="Path to JSONL logs")
    p_triage.add_argument("--json", action="store_true", help="Output raw JSON")

    p_pb = sub.add_parser("playbook", help="Generate NIST 800-61 playbook")
    p_pb.add_argument("--incident", default="INC-001")
    p_pb.add_argument("--severity", default="CRITICAL")
    p_pb.add_argument("--techniques", nargs="+", default=["T1059.001", "T1003.001"])
    p_pb.add_argument("--entity", default="FIN-WS-014")

    sub.add_parser("mcp", help="Run JSON-RPC 2.0 MCP server on stdio")

    args = parser.parse_args()
    if args.command == "triage":
        report = triage_file(args.path)
        if args.json:
            print(json.dumps(report, indent=2))
            return
        print(f"H.E.I.M.D.A.L.L. v1.0.0 | Events: {report['events_analyzed']} | Findings: {report['total_findings']} | Incidents: {report['total_incidents']}")
        for inc in report["incidents"]:
            print(f"[{inc['severity']}] {inc['incident_id']} | Entity: {inc['entity']} | Score: {inc['risk_score']}/100 | SLA: {inc['recommended_sla']}")
            print(f"  Tactics: {', '.join(inc['kill_chain_stages'])}")
            print(f"  MITRE:   {', '.join(inc['mitre_techniques'])}")
            for f in inc["findings"]:
                print(f"    - {f['rule_id']} ({f['technique_id']}): {f['title']}")
    elif args.command == "playbook":
        pb = generate_playbook(args.incident, args.severity, args.techniques, args.entity)
        print(json.dumps(pb.to_dict(), indent=2))
    elif args.command == "mcp":
        serve_stdio()


if __name__ == "__main__":
    main()
