import json
from collections import defaultdict
from typing import List, Dict, Any
from .models import SecurityEvent, DetectionFinding, CorrelatedIncident
from .detector import run_detections
from .playbook import SLA_MAP

SEVERITY_WEIGHT = {"CRITICAL": 35, "HIGH": 22, "MEDIUM": 12, "LOW": 5}
SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def load_events_jsonl(path: str) -> List[SecurityEvent]:
    events: List[SecurityEvent] = []
    with open(path, "r", encoding="utf-8") as f:
        for idx, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            events.append(
                SecurityEvent(
                    event_id=str(obj.get("event_id", f"EV-{idx:04d}")),
                    timestamp=str(obj.get("timestamp", "")),
                    source=str(obj.get("source", "siem")),
                    host=str(obj.get("host", "unknown-host")),
                    user=str(obj.get("user", "unknown-user")),
                    src_ip=str(obj.get("src_ip", "")),
                    event_type=str(obj.get("event_type", "generic")),
                    command_line=str(obj.get("command_line", "")),
                    process_name=str(obj.get("process_name", "")),
                    dest_ip=str(obj.get("dest_ip", "")),
                    bytes_out=int(obj.get("bytes_out", 0) or 0),
                    geo=str(obj.get("geo", "")),
                    status=str(obj.get("status", "")),
                    raw=obj,
                )
            )
    return events


def correlate_findings(findings: List[DetectionFinding]) -> List[CorrelatedIncident]:
    grouped = defaultdict(list)
    for f in findings:
        key = f.host or f.user or f.src_ip or "global"
        grouped[key].append(f)

    incidents: List[CorrelatedIncident] = []
    for idx, (entity, group) in enumerate(grouped.items(), start=1):
        max_sev = max(group, key=lambda x: SEVERITY_ORDER.get(x.severity, 0)).severity
        raw_score = sum(SEVERITY_WEIGHT.get(x.severity, 10) for x in group)
        tactics = list(dict.fromkeys(x.tactic for x in group))
        techniques = list(dict.fromkeys(x.technique_id for x in group))
        # Multi-stage bonus for kill-chain progression
        if len(tactics) >= 3:
            raw_score += 20
            max_sev = "CRITICAL"
        risk_score = min(100, raw_score)
        incidents.append(
            CorrelatedIncident(
                incident_id=f"INC-{idx:03d}",
                entity=entity,
                entity_type="host" if any(x.host == entity for x in group) else "user",
                severity=max_sev,
                risk_score=risk_score,
                kill_chain_stages=tactics,
                mitre_techniques=techniques,
                findings=group,
                recommended_sla=SLA_MAP.get(max_sev, SLA_MAP["MEDIUM"]),
                summary=f"{len(group)} correlated detections across {len(tactics)} MITRE tactics on {entity}.",
            )
        )

    incidents.sort(key=lambda inc: inc.risk_score, reverse=True)
    return incidents


def triage_file(path: str) -> Dict[str, Any]:
    events = load_events_jsonl(path)
    findings = run_detections(events)
    incidents = correlate_findings(findings)
    return {
        "events_analyzed": len(events),
        "total_findings": len(findings),
        "total_incidents": len(incidents),
        "highest_severity": incidents[0].severity if incidents else "NONE",
        "incidents": [inc.to_dict() for inc in incidents],
    }
