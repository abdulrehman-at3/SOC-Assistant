"""Small MITRE ATT&CK catalogue (enterprise matrix). Mapping is rule/evidence based, not guessed."""

TECHNIQUES = {
    "T1059": ("Command and Scripting Interpreter", "Execution"),
    "T1059.001": ("Command and Scripting Interpreter: PowerShell", "Execution"),
    "T1059.003": ("Command and Scripting Interpreter: Windows Command Shell", "Execution"),
    "T1059.005": ("Command and Scripting Interpreter: Visual Basic", "Execution"),
    "T1204.002": ("User Execution: Malicious File", "Execution"),
    "T1566.001": ("Phishing: Spearphishing Attachment", "Initial Access"),
    "T1053.005": ("Scheduled Task/Job: Scheduled Task", "Persistence"),
    "T1547.001": ("Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder", "Persistence"),
    "T1003.001": ("OS Credential Dumping: LSASS Memory", "Credential Access"),
    "T1110": ("Brute Force", "Credential Access"),
    "T1078": ("Valid Accounts", "Defense Evasion"),
    "T1027": ("Obfuscated Files or Information", "Defense Evasion"),
    "T1140": ("Deobfuscate/Decode Files or Information", "Defense Evasion"),
    "T1218.011": ("System Binary Proxy Execution: Rundll32", "Defense Evasion"),
    "T1562.001": ("Impair Defenses: Disable or Modify Tools", "Defense Evasion"),
    "T1105": ("Ingress Tool Transfer", "Command and Control"),
    "T1071.001": ("Application Layer Protocol: Web Protocols", "Command and Control"),
    "T1071.004": ("Application Layer Protocol: DNS", "Command and Control"),
    "T1021.001": ("Remote Services: Remote Desktop Protocol", "Lateral Movement"),
    "T1021.002": ("Remote Services: SMB/Windows Admin Shares", "Lateral Movement"),
    "T1490": ("Inhibit System Recovery", "Impact"),
    "T1486": ("Data Encrypted for Impact", "Impact"),
}


def technique(tid):
    tid = tid.strip().upper()
    name, tactic = TECHNIQUES.get(tid, ("Unknown technique", "Unknown"))
    return {
        "id": tid, "name": name, "tactic": tactic,
        "url": "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/",
    }


def split_ids(text):
    """Parse 'T1059.001, T1027' style strings into a clean id list."""
    import re
    return [m.upper() for m in re.findall(r"T\d{4}(?:\.\d{3})?", str(text or ""), flags=re.I)]
