from dataclasses import dataclass, field, asdict
from typing import List, Dict, Any, Optional


@dataclass
class SecurityEvent:
    event_id: str
    timestamp: str
    source: str
    host: str
    user: str
    src_ip: str
    event_type: str
    command_line: str = ""
    process_name: str = ""
    dest_ip: str = ""
    bytes_out: int = 0
    geo: str = ""
    status: str = ""
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class DetectionFinding:
    rule_id: str
    title: str
    severity: str
    confidence: int
    tactic: str
    technique_id: str
    technique_name: str
    rationale: str
    event_ids: List[str] = field(default_factory=list)
    host: str = ""
    user: str = ""
    src_ip: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class CorrelatedIncident:
    incident_id: str
    entity: str
    entity_type: str
    severity: str
    risk_score: int
    kill_chain_stages: List[str]
    mitre_techniques: List[str]
    findings: List[DetectionFinding]
    recommended_sla: str
    summary: str

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["findings"] = [f.to_dict() for f in self.findings]
        return d


@dataclass
class PlaybookStep:
    phase: str
    action: str
    owner: str
    command_hint: Optional[str] = None


@dataclass
class IncidentPlaybook:
    incident_id: str
    severity: str
    sla: str
    techniques: List[str]
    steps: List[PlaybookStep]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
