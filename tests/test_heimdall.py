import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from heimdall.scanner import triage_file
from heimdall.mitre import lookup_technique
from heimdall.playbook import generate_playbook
from heimdall.mcp_server import handle_request

SAMPLES = os.path.join(os.path.dirname(__file__), "..", "samples")


class TestHeimdallSOC(unittest.TestCase):
    def test_breach_triage_detects_critical_incident(self):
        res = triage_file(os.path.join(SAMPLES, "enterprise_breach_logs.jsonl"))
        self.assertEqual(res["events_analyzed"], 14)
        self.assertGreaterEqual(res["total_findings"], 6)
        self.assertEqual(res["highest_severity"], "CRITICAL")
        self.assertEqual(res["incidents"][0]["risk_score"], 100)

    def test_clean_baseline_zero_findings(self):
        res = triage_file(os.path.join(SAMPLES, "baseline_clean_logs.jsonl"))
        self.assertEqual(res["total_findings"], 0)
        self.assertEqual(res["total_incidents"], 0)
        self.assertEqual(res["highest_severity"], "NONE")

    def test_mitre_mapping_lsass(self):
        info = lookup_technique("T1003.001")
        self.assertEqual(info["tactic"], "Credential Access")
        self.assertIn("LSASS", info["name"])

    def test_playbook_generation_includes_containment(self):
        pb = generate_playbook("INC-001", "CRITICAL", ["T1059.001", "T1003.001", "T1048"], "FIN-WS-014")
        phases = [s.phase for s in pb.steps]
        self.assertIn("Containment", phases)
        self.assertIn("Eradication", phases)
        self.assertIn("15 minutes", pb.sla)

    def test_mcp_initialize_and_tools_list(self):
        init = handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertEqual(init["result"]["serverInfo"]["name"], "heimdall-soc-triage")
        tools = handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = [t["name"] for t in tools["result"]["tools"]]
        self.assertIn("triage_logs", names)
        self.assertIn("generate_ir_playbook", names)

    def test_mcp_tool_call_triage(self):
        path = os.path.join(SAMPLES, "enterprise_breach_logs.jsonl")
        resp = handle_request({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "triage_logs", "arguments": {"path": path}},
        })
        self.assertIn("FIN-WS-014", resp["result"]["content"][0]["text"])


if __name__ == "__main__":
    unittest.main()
