"""Embedded subset of the MITRE ATT&CK Enterprise matrix.

Only the techniques most relevant for a SOC / the bundled rules are included,
which keeps the project offline-friendly.  Used to label alerts and to render
the detection-coverage heatmap ("which attacker behaviours can we see?").
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional

TACTICS = [
    ("reconnaissance", "Reconnaissance", "TA0043"),
    ("resource-development", "Resource Development", "TA0042"),
    ("initial-access", "Initial Access", "TA0001"),
    ("execution", "Execution", "TA0002"),
    ("persistence", "Persistence", "TA0003"),
    ("privilege-escalation", "Privilege Escalation", "TA0004"),
    ("defense-evasion", "Defense Evasion", "TA0005"),
    ("credential-access", "Credential Access", "TA0006"),
    ("discovery", "Discovery", "TA0007"),
    ("lateral-movement", "Lateral Movement", "TA0008"),
    ("collection", "Collection", "TA0009"),
    ("command-and-control", "Command and Control", "TA0011"),
    ("exfiltration", "Exfiltration", "TA0010"),
    ("impact", "Impact", "TA0040"),
]
TACTIC_NAMES = {k: n for k, n, _ in TACTICS}

_R, _RD, _IA, _EX, _PE, _PR, _DE, _CA, _DI, _LM, _CO, _C2, _EF, _IM = (t[0] for t in TACTICS)

# id -> (name, tactics)
TECHNIQUES: Dict[str, tuple] = {
    "T1595": ("Active Scanning", [_R]),
    "T1505": ("Server Software Component", [_PE]),
    "T1543": ("Create or Modify System Process", [_PE, _PR]),
    "T1547": ("Boot or Logon Autostart Execution", [_PE, _PR]),
    "T1548": ("Abuse Elevation Control Mechanism", [_PR, _DE]),
    "T1562": ("Impair Defenses", [_DE]),
    "T1569": ("System Services", [_EX]),
    "T1550": ("Use Alternate Authentication Material", [_DE, _LM]),
    "T1552": ("Unsecured Credentials", [_CA]),
    "T1558": ("Steal or Forge Kerberos Tickets", [_CA]),
    "T1568": ("Dynamic Resolution", [_C2]),
    "T1588": ("Obtain Capabilities", [_RD]),
    "T1595.002": ("Vulnerability Scanning", [_R]),
    "T1595.003": ("Wordlist Scanning", [_R]),
    "T1592": ("Gather Victim Host Information", [_R]),
    "T1589": ("Gather Victim Identity Information", [_R]),
    "T1583": ("Acquire Infrastructure", [_RD]),
    "T1588.002": ("Obtain Capabilities: Tool", [_RD]),
    "T1190": ("Exploit Public-Facing Application", [_IA]),
    "T1133": ("External Remote Services", [_IA, _PE]),
    "T1078": ("Valid Accounts", [_IA, _PE, _PR, _DE]),
    "T1566": ("Phishing", [_IA]),
    "T1566.001": ("Spearphishing Attachment", [_IA]),
    "T1566.002": ("Spearphishing Link", [_IA]),
    "T1059": ("Command and Scripting Interpreter", [_EX]),
    "T1059.001": ("PowerShell", [_EX]),
    "T1059.003": ("Windows Command Shell", [_EX]),
    "T1059.004": ("Unix Shell", [_EX]),
    "T1047": ("Windows Management Instrumentation", [_EX]),
    "T1204": ("User Execution", [_EX]),
    "T1569.002": ("Service Execution", [_EX]),
    "T1053": ("Scheduled Task/Job", [_EX, _PE, _PR]),
    "T1053.003": ("Cron", [_EX, _PE, _PR]),
    "T1053.005": ("Scheduled Task", [_EX, _PE, _PR]),
    "T1136": ("Create Account", [_PE]),
    "T1136.001": ("Local Account", [_PE]),
    "T1098": ("Account Manipulation", [_PE, _PR]),
    "T1098.004": ("SSH Authorized Keys", [_PE, _PR]),
    "T1505.003": ("Web Shell", [_PE]),
    "T1543.002": ("Systemd Service", [_PE, _PR]),
    "T1543.003": ("Windows Service", [_PE, _PR]),
    "T1547.001": ("Registry Run Keys / Startup Folder", [_PE, _PR]),
    "T1548.003": ("Sudo and Sudo Caching", [_PR, _DE]),
    "T1068": ("Exploitation for Privilege Escalation", [_PR]),
    "T1070": ("Indicator Removal", [_DE]),
    "T1070.001": ("Clear Windows Event Logs", [_DE]),
    "T1070.002": ("Clear Linux or Mac System Logs", [_DE]),
    "T1070.003": ("Clear Command History", [_DE]),
    "T1027": ("Obfuscated Files or Information", [_DE]),
    "T1027.010": ("Command Obfuscation", [_DE]),
    "T1140": ("Deobfuscate/Decode Files or Information", [_DE]),
    "T1218": ("System Binary Proxy Execution", [_DE]),
    "T1562.001": ("Disable or Modify Tools", [_DE]),
    "T1562.004": ("Disable or Modify System Firewall", [_DE]),
    "T1110": ("Brute Force", [_CA]),
    "T1110.001": ("Password Guessing", [_CA]),
    "T1110.003": ("Password Spraying", [_CA]),
    "T1110.004": ("Credential Stuffing", [_CA]),
    "T1003": ("OS Credential Dumping", [_CA]),
    "T1003.001": ("LSASS Memory", [_CA]),
    "T1003.008": ("/etc/passwd and /etc/shadow", [_CA]),
    "T1552.001": ("Credentials In Files", [_CA]),
    "T1558.003": ("Kerberoasting", [_CA]),
    "T1087": ("Account Discovery", [_DI]),
    "T1082": ("System Information Discovery", [_DI]),
    "T1083": ("File and Directory Discovery", [_DI]),
    "T1046": ("Network Service Discovery", [_DI]),
    "T1018": ("Remote System Discovery", [_DI]),
    "T1033": ("System Owner/User Discovery", [_DI]),
    "T1057": ("Process Discovery", [_DI]),
    "T1069": ("Permission Groups Discovery", [_DI]),
    "T1021": ("Remote Services", [_LM]),
    "T1021.001": ("Remote Desktop Protocol", [_LM]),
    "T1021.002": ("SMB/Windows Admin Shares", [_LM]),
    "T1021.004": ("SSH", [_LM]),
    "T1550.002": ("Pass the Hash", [_LM, _DE]),
    "T1570": ("Lateral Tool Transfer", [_LM]),
    "T1005": ("Data from Local System", [_CO]),
    "T1213": ("Data from Information Repositories", [_CO]),
    "T1560": ("Archive Collected Data", [_CO]),
    "T1560.001": ("Archive via Utility", [_CO]),
    "T1071": ("Application Layer Protocol", [_C2]),
    "T1071.001": ("Web Protocols", [_C2]),
    "T1071.004": ("DNS", [_C2]),
    "T1090": ("Proxy", [_C2]),
    "T1105": ("Ingress Tool Transfer", [_C2]),
    "T1219": ("Remote Access Software", [_C2]),
    "T1568.002": ("Domain Generation Algorithms", [_C2]),
    "T1571": ("Non-Standard Port", [_C2]),
    "T1572": ("Protocol Tunneling", [_C2]),
    "T1573": ("Encrypted Channel", [_C2]),
    "T1030": ("Data Transfer Size Limits", [_EF]),
    "T1041": ("Exfiltration Over C2 Channel", [_EF]),
    "T1048": ("Exfiltration Over Alternative Protocol", [_EF]),
    "T1567": ("Exfiltration Over Web Service", [_EF]),
    "T1485": ("Data Destruction", [_IM]),
    "T1486": ("Data Encrypted for Impact", [_IM]),
    "T1489": ("Service Stop", [_IM]),
    "T1490": ("Inhibit System Recovery", [_IM]),
    "T1496": ("Resource Hijacking", [_IM]),
    "T1498": ("Network Denial of Service", [_IM]),
    "T1531": ("Account Access Removal", [_IM]),
}


def url(technique_id: str) -> str:
    return "https://attack.mitre.org/techniques/" + technique_id.replace(".", "/") + "/"


def technique(technique_id: str) -> Dict[str, Any]:
    tid = technique_id.upper()
    entry = TECHNIQUES.get(tid)
    parent = tid.split(".")[0]
    if entry is None and parent in TECHNIQUES:
        name, tactics = TECHNIQUES[parent]
        entry = (f"{name} (sub-technique {tid})", tactics)
    if entry is None:
        entry = (tid, [])
    name, tactics = entry
    return {"id": tid, "name": name, "tactics": list(tactics), "parent": parent if "." in tid else None,
            "url": url(tid)}


def matrix(rules: Iterable[Dict[str, Any]], alert_counts: Optional[Dict[str, int]] = None) -> List[Dict[str, Any]]:
    """Build the coverage matrix: tactics -> techniques with rule / alert counts.

    Sub-technique coverage is rolled up into its parent cell, so the heatmap
    stays readable while the details list every rule.
    """
    alert_counts = alert_counts or {}
    cells: Dict[str, Dict[str, Any]] = {}

    def cell(tid: str) -> Dict[str, Any]:
        if tid not in cells:
            info = technique(tid)
            cells[tid] = {"id": tid, "name": info["name"], "tactics": info["tactics"],
                          "url": info["url"], "rules": [], "alerts": 0}
        return cells[tid]

    for tid, (_name, _tactics) in TECHNIQUES.items():
        if "." not in tid:
            cell(tid)

    for r in rules:
        if not r.get("enabled", True):
            continue
        for tid in r.get("techniques", []):
            parent = tid.split(".")[0]
            c = cell(parent)
            if not c["tactics"]:
                c["tactics"] = list({t for t in r.get("tactics", [])})
            label = {"id": r["id"], "title": r["title"], "technique": tid, "level": r["level"]}
            if label not in c["rules"]:
                c["rules"].append(label)

    for tid, count in alert_counts.items():
        cell(tid.split(".")[0])["alerts"] += count

    out = []
    for key, name, ta_id in TACTICS:
        techs = sorted((c for c in cells.values() if key in c["tactics"]),
                       key=lambda c: (-len(c["rules"]), c["id"]))
        out.append({"id": key, "name": name, "external_id": ta_id,
                    "techniques": [{"id": c["id"], "name": c["name"], "url": c["url"],
                                    "rule_count": len(c["rules"]), "rules": c["rules"],
                                    "alerts": c["alerts"]} for c in techs]})
    return out


def coverage_stats(rules: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    m = matrix(rules)
    total = sum(len(t["techniques"]) for t in m)
    covered = sum(1 for t in m for c in t["techniques"] if c["rule_count"])
    per_tactic = {t["id"]: sum(1 for c in t["techniques"] if c["rule_count"]) for t in m}
    return {"techniques_total": total, "techniques_covered": covered,
            "coverage_pct": round(100.0 * covered / total, 1) if total else 0.0,
            "per_tactic": per_tactic}
