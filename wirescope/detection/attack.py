"""MITRE ATT&CK pointers for findings.

Each heuristic finding title is mapped to the ATT&CK technique(s) it *may*
relate to. This is a reading aid for an analyst ("what would this look like
if it were malicious, and where do I read more?"), not a claim that the
technique happened - the findings themselves stay hedged.
"""

from __future__ import annotations

from wirescope.models import Finding

# Technique ID -> name (ATT&CK Enterprise).
TECHNIQUES: dict[str, str] = {
    "T1018": "Remote System Discovery",
    "T1040": "Network Sniffing",
    "T1041": "Exfiltration Over C2 Channel",
    "T1046": "Network Service Discovery",
    "T1048": "Exfiltration Over Alternative Protocol",
    "T1059": "Command and Scripting Interpreter",
    "T1071": "Application Layer Protocol",
    "T1071.004": "Application Layer Protocol: DNS",
    "T1105": "Ingress Tool Transfer",
    "T1190": "Exploit Public-Facing Application",
    "T1505.003": "Server Software Component: Web Shell",
    "T1552": "Unsecured Credentials",
    "T1557.002": "Adversary-in-the-Middle: ARP Cache Poisoning",
    "T1568.002": "Dynamic Resolution: Domain Generation Algorithms",
    "T1571": "Non-Standard Port",
    "T1595": "Active Scanning",
    "T1595.002": "Active Scanning: Vulnerability Scanning",
    "T1595.003": "Active Scanning: Wordlist Scanning",
}

# Finding title prefix -> technique IDs. The first matching prefix wins, so
# longer / more specific prefixes come first.
_BY_TITLE_PREFIX: list[tuple[str, list[str]]] = [
    ("Web attack pattern in HTTP request (command injection", ["T1190", "T1505.003", "T1059"]),
    ("Web attack pattern in HTTP request", ["T1190"]),
    ("Security scanner / attack tool User-Agent (gobuster)", ["T1595.003"]),
    ("Security scanner / attack tool User-Agent (DirBuster)", ["T1595.003"]),
    ("Security scanner / attack tool User-Agent (ffuf)", ["T1595.003"]),
    ("Security scanner / attack tool User-Agent (wfuzz)", ["T1595.003"]),
    ("Security scanner / attack tool User-Agent", ["T1595.002"]),
    ("Host contacted many distinct destination ports", ["T1046"]),
    ("High SYN-to-ACK ratio", ["T1046"]),
    ("Host communicated with many unique peers", ["T1018"]),
    ("Possible DNS tunneling", ["T1071.004", "T1048"]),
    ("Unusually long DNS label", ["T1071.004"]),
    ("Many NXDOMAIN answers for one host", ["T1568.002"]),
    ("Possible beaconing", ["T1071"]),
    ("Cleartext credentials observed", ["T1552", "T1040"]),
    ("Executable or script downloaded over HTTP", ["T1105"]),
    ("Possible ARP inconsistency", ["T1557.002"]),
    ("Large data transfer observed", ["T1048", "T1041"]),
    ("Traffic to an uncommon port", ["T1571"]),
]


def techniques_for(title: str) -> list[str]:
    for prefix, ids in _BY_TITLE_PREFIX:
        if title.startswith(prefix):
            return list(ids)
    return []


def annotate(findings: list[Finding]) -> list[Finding]:
    """Fill ``mitre_attack`` on findings that don't have it yet."""
    for finding in findings:
        if not finding.mitre_attack:
            finding.mitre_attack = techniques_for(finding.title)
    return findings


def describe(technique_id: str) -> str:
    """'T1046 Network Service Discovery' (or just the ID if unknown)."""
    name = TECHNIQUES.get(technique_id)
    return f"{technique_id} {name}" if name else technique_id


def url(technique_id: str) -> str:
    """Link to the technique page on attack.mitre.org."""
    return "https://attack.mitre.org/techniques/" + technique_id.replace(".", "/") + "/"
