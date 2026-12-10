from typing import Dict

MITRE_TECHNIQUES: Dict[str, Dict[str, str]] = {
    "T1110.001": {
        "tactic": "Credential Access",
        "name": "Brute Force: Password Guessing",
        "description": "Repeated failed authentication attempts followed by anomalous success.",
    },
    "T1078": {
        "tactic": "Initial Access",
        "name": "Valid Accounts",
        "description": "Anomalous sign-in from impossible travel or untrusted ASN/geolocation.",
    },
    "T1059.001": {
        "tactic": "Execution",
        "name": "Command and Scripting Interpreter: PowerShell",
        "description": "Obfuscated, encoded, or download-cradle PowerShell execution.",
    },
    "T1003.001": {
        "tactic": "Credential Access",
        "name": "OS Credential Dumping: LSASS Memory",
        "description": "Unauthorized memory access or dump of lsass.exe process.",
    },
    "T1558.003": {
        "tactic": "Credential Access",
        "name": "Steal or Forge Kerberos Tickets: Kerberoasting",
        "description": "High-volume RC4 TGS service ticket requests for SPNs.",
    },
    "T1548.002": {
        "tactic": "Privilege Escalation",
        "name": "Abuse Elevation Control Mechanism: Bypass UAC",
        "description": "Privilege escalation or suspicious admin group modification.",
    },
    "T1071.001": {
        "tactic": "Command and Control",
        "name": "Application Layer Protocol: Web Protocols",
        "description": "Periodic C2 beaconing to external suspicious infrastructure.",
    },
    "T1048": {
        "tactic": "Exfiltration",
        "name": "Exfiltration Over Alternative Protocol",
        "description": "High-volume outbound data transfer to external unapproved endpoint.",
    },
}


def lookup_technique(technique_id: str) -> Dict[str, str]:
    return MITRE_TECHNIQUES.get(
        technique_id,
        {
            "tactic": "Unknown",
            "name": "Unmapped Technique",
            "description": "No local MITRE mapping available.",
        },
    )
