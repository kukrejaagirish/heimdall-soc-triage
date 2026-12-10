import re
from collections import defaultdict
from typing import List
from .models import SecurityEvent, DetectionFinding
from .mitre import lookup_technique


ENCODED_PS_RE = re.compile(r"(-enc|-encodedcommand|frombase64string|iex\s*\(|invoke-expression|downloadstring)", re.I)
LSASS_RE = re.compile(r"(lsass\.exe|procdump|comsvcs\.dll|minidump|sekurlsa)", re.I)
PRIVESC_RE = re.compile(r"(net\s+localgroup\s+administrators|runas|bypassuac|eventvwr\.exe|fodhelper\.exe)", re.I)


def run_detections(events: List[SecurityEvent]) -> List[DetectionFinding]:
    findings: List[DetectionFinding] = []

    # 1. Brute-force followed by success (per user + src_ip)
    auth_by_actor = defaultdict(list)
    for ev in events:
        if ev.event_type in ("auth_failed", "auth_success"):
            auth_by_actor[(ev.user, ev.src_ip)].append(ev)

    for (user, src_ip), evs in auth_by_actor.items():
        fails = [e for e in evs if e.event_type == "auth_failed"]
        succs = [e for e in evs if e.event_type == "auth_success"]
        if len(fails) >= 4 and succs:
            tech = lookup_technique("T1110.001")
            findings.append(
                DetectionFinding(
                    rule_id="HEIMDALL-001",
                    title="Brute-Force Compromise (Failures Followed by Success)",
                    severity="HIGH",
                    confidence=92,
                    tactic=tech["tactic"],
                    technique_id="T1110.001",
                    technique_name=tech["name"],
                    rationale=f"{len(fails)} failed logins for {user} from {src_ip} followed by successful auth.",
                    event_ids=[e.event_id for e in fails + succs],
                    host=succs[-1].host,
                    user=user,
                    src_ip=src_ip,
                )
            )

    # 2. Impossible Travel / Geo Anomaly (same user from 2+ distinct countries in short window)
    geos_by_user = defaultdict(list)
    for ev in events:
        if ev.event_type == "auth_success" and ev.geo:
            geos_by_user[ev.user].append(ev)

    for user, evs in geos_by_user.items():
        distinct_geos = {e.geo for e in evs}
        if len(distinct_geos) >= 2:
            tech = lookup_technique("T1078")
            findings.append(
                DetectionFinding(
                    rule_id="HEIMDALL-002",
                    title="Impossible Travel / Multi-Geo Valid Account Anomaly",
                    severity="HIGH",
                    confidence=88,
                    tactic=tech["tactic"],
                    technique_id="T1078",
                    technique_name=tech["name"],
                    rationale=f"User {user} authenticated from multiple geolocations: {', '.join(sorted(distinct_geos))}.",
                    event_ids=[e.event_id for e in evs],
                    host=evs[-1].host,
                    user=user,
                    src_ip=evs[-1].src_ip,
                )
            )

    # 3. Encoded / Download-Cradle PowerShell
    for ev in events:
        if ev.command_line and ENCODED_PS_RE.search(ev.command_line):
            tech = lookup_technique("T1059.001")
            findings.append(
                DetectionFinding(
                    rule_id="HEIMDALL-003",
                    title="Obfuscated or Cradle PowerShell Execution",
                    severity="CRITICAL",
                    confidence=95,
                    tactic=tech["tactic"],
                    technique_id="T1059.001",
                    technique_name=tech["name"],
                    rationale=f"Suspicious PowerShell flags/cradle on {ev.host}: {ev.command_line[:90]}",
                    event_ids=[ev.event_id],
                    host=ev.host,
                    user=ev.user,
                    src_ip=ev.src_ip,
                )
            )

    # 4. LSASS Credential Dumping
    for ev in events:
        haystack = f"{ev.process_name} {ev.command_line}"
        if LSASS_RE.search(haystack):
            tech = lookup_technique("T1003.001")
            findings.append(
                DetectionFinding(
                    rule_id="HEIMDALL-004",
                    title="LSASS Memory Access / Credential Dump Attempt",
                    severity="CRITICAL",
                    confidence=97,
                    tactic=tech["tactic"],
                    technique_id="T1003.001",
                    technique_name=tech["name"],
                    rationale=f"Credential dumping indicator on {ev.host} by {ev.user}.",
                    event_ids=[ev.event_id],
                    host=ev.host,
                    user=ev.user,
                    src_ip=ev.src_ip,
                )
            )

    # 5. Privilege Escalation / Local Admin Abuse
    for ev in events:
        if ev.command_line and PRIVESC_RE.search(ev.command_line):
            tech = lookup_technique("T1548.002")
            findings.append(
                DetectionFinding(
                    rule_id="HEIMDALL-005",
                    title="Privilege Escalation / Admin Group Modification",
                    severity="HIGH",
                    confidence=90,
                    tactic=tech["tactic"],
                    technique_id="T1548.002",
                    technique_name=tech["name"],
                    rationale=f"Privilege escalation command detected on {ev.host}: {ev.command_line[:80]}",
                    event_ids=[ev.event_id],
                    host=ev.host,
                    user=ev.user,
                    src_ip=ev.src_ip,
                )
            )

    # 6. C2 Beaconing (repeated outbound connections to same external IP)
    beacons = defaultdict(list)
    for ev in events:
        if ev.event_type == "network_conn" and ev.dest_ip:
            beacons[(ev.host, ev.dest_ip)].append(ev)

    for (host, dest_ip), evs in beacons.items():
        if len(evs) >= 4:
            tech = lookup_technique("T1071.001")
            findings.append(
                DetectionFinding(
                    rule_id="HEIMDALL-006",
                    title="Periodic C2 Beaconing Pattern",
                    severity="HIGH",
                    confidence=89,
                    tactic=tech["tactic"],
                    technique_id="T1071.001",
                    technique_name=tech["name"],
                    rationale=f"{len(evs)} periodic outbound sessions from {host} to {dest_ip}.",
                    event_ids=[e.event_id for e in evs],
                    host=host,
                    user=evs[0].user,
                    src_ip=evs[0].src_ip,
                )
            )

    # 7. High-Volume Data Exfiltration (>= 50 MB outbound)
    for ev in events:
        if ev.bytes_out >= 50 * 1024 * 1024:
            tech = lookup_technique("T1048")
            mb = round(ev.bytes_out / (1024 * 1024), 1)
            findings.append(
                DetectionFinding(
                    rule_id="HEIMDALL-007",
                    title="Large Outbound Data Exfiltration Spike",
                    severity="CRITICAL",
                    confidence=94,
                    tactic=tech["tactic"],
                    technique_id="T1048",
                    technique_name=tech["name"],
                    rationale=f"{mb} MB transferred outbound from {ev.host} to {ev.dest_ip or 'external'}.",
                    event_ids=[ev.event_id],
                    host=ev.host,
                    user=ev.user,
                    src_ip=ev.src_ip,
                )
            )

    return findings
