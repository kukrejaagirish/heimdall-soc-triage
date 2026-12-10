from typing import List
from .models import IncidentPlaybook, PlaybookStep


SLA_MAP = {
    "CRITICAL": "15 minutes (P1 Immediate Escalation)",
    "HIGH": "1 hour (P2 Priority Triage)",
    "MEDIUM": "4 hours (P3 Standard Queue)",
    "LOW": "24 hours (P4 Informational)",
}


def generate_playbook(incident_id: str, severity: str, techniques: List[str], entity: str = "affected-asset") -> IncidentPlaybook:
    steps: List[PlaybookStep] = [
        PlaybookStep(
            phase="Identification",
            action=f"Validate alert telemetry and timeline for entity '{entity}' across SIEM/EDR.",
            owner="SOC Tier-1 / Tier-2",
        ),
        PlaybookStep(
            phase="Containment",
            action=f"Isolate compromised host/account '{entity}' from corporate network and revoke active OAuth/Kerberos sessions.",
            owner="SOC Tier-2 / IAM",
            command_hint=f"Invoke-EDRHostIsolation -Target '{entity}'",
        ),
    ]

    if any(t.startswith("T1003") or t.startswith("T1110") or t == "T1078" for t in techniques):
        steps.append(
            PlaybookStep(
                phase="Eradication",
                action="Force password reset, revoke refresh tokens, and rotate KRBTGT/service credentials if LSASS touched.",
                owner="IAM / AD Admin",
            )
        )

    if any(t.startswith("T1059") for t in techniques):
        steps.append(
            PlaybookStep(
                phase="Eradication",
                action="Capture PowerShell ScriptBlock logs (Event ID 4104), kill malicious PIDs, and quarantine dropped payloads.",
                owner="Incident Response",
                command_hint="Get-WinEvent -LogName 'Microsoft-Windows-PowerShell/Operational' -MaxEvents 50",
            )
        )

    if any(t.startswith("T1071") or t == "T1048" for t in techniques):
        steps.append(
            PlaybookStep(
                phase="Containment",
                action="Block C2/exfiltration destination IPs at perimeter firewall & proxy; preserve PCAP/NetFlow.",
                owner="NetSec",
            )
        )

    steps.append(
        PlaybookStep(
            phase="Recovery & Lessons Learned",
            action="Re-image or verify clean host baseline, re-enable access with MFA, and update SIEM correlation rules.",
            owner="SOC Lead",
        )
    )

    return IncidentPlaybook(
        incident_id=incident_id,
        severity=severity,
        sla=SLA_MAP.get(severity, SLA_MAP["MEDIUM"]),
        techniques=sorted(set(techniques)),
        steps=steps,
    )
