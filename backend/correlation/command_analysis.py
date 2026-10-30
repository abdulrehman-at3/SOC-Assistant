"""Static command-line analysis. Nothing is ever executed - encoded payloads are only decoded as text.

The output is a list of *indicators* for the analyst, never a "malicious" verdict.
"""
import base64
import re

# PowerShell accepts any unambiguous prefix of -EncodedCommand (-e, -ec, -enc, ...)
_ENC = sorted({"e", "ec"} | {"encodedcommand"[:i] for i in range(2, 15)}, key=len, reverse=True)
ENCODED_RE = re.compile(r"(?i)(?:^|\s)[-/](?:%s)\s+(?P<b64>[A-Za-z0-9+/=]{8,})" % "|".join(_ENC))
URL_RE = re.compile(r"https?://[^\s'\"<>)]+", re.I)
PS_RE = re.compile(r"(?i)\b(?:powershell|pwsh)(?:\.exe)?\b")

# key, title, severity, MITRE ids, regex, explanation
PATTERNS = [
    ("ps.bypass", "ExecutionPolicy Bypass", "HIGH", ["T1059.001"],
     r"(?i)[-/](?:ep|exec|executionpolicy)\s+(?:bypass|unrestricted)",
     "Script execution policy was overridden for this process."),
    ("ps.iex", "Invoke-Expression (IEX)", "HIGH", ["T1059.001"],
     r"(?i)\b(?:invoke-expression|iex)\b",
     "Evaluates a string as code - common in download-and-execute chains."),
    ("ps.download", "Network-related command", "HIGH", ["T1105", "T1059.001"],
     r"(?i)\b(?:downloadstring|downloadfile|downloaddata|invoke-webrequest|invoke-restmethod|iwr|start-bitstransfer|net\.webclient)\b",
     "Downloads content from a remote location."),
    ("ps.frombase64", "Base64 decoding routine", "MEDIUM", ["T1140", "T1027"],
     r"(?i)frombase64string", "Decodes an obfuscated blob at runtime."),
    ("ps.hidden", "Hidden window", "MEDIUM", ["T1059.001"],
     r"(?i)[-/](?:w|win|windowstyle)\s+hidden", "Runs without a visible window."),
    ("ps.noprofile", "NoProfile switch", "LOW", ["T1059.001"],
     r"(?i)[-/]nop(?:rofile)?\b", "Skips the user profile (often used by automation and by attackers)."),
    ("def.tamper", "Security tooling tampering", "HIGH", ["T1562.001"],
     r"(?i)set-mppreference\s+.*-disable(?:realtimemonitoring|behaviormonitoring|ioavprotection)",
     "Attempts to weaken endpoint protection."),
    ("cred.dump", "Credential dumping tool / LSASS access", "CRITICAL", ["T1003.001"],
     r"(?i)mimikatz|sekurlsa|procdump(?:64)?(?:\.exe)?\s.*lsass|comsvcs\.dll.*minidump|lsass\.dmp",
     "Reads credential material from LSASS memory."),
    ("impact.shadow", "Shadow copy / backup deletion", "CRITICAL", ["T1490"],
     r"(?i)vssadmin(?:\.exe)?\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|wbadmin\s+delete\s+(?:catalog|backup)|bcdedit.*recoveryenabled\s+no",
     "Removes recovery options - a common ransomware precursor."),
    ("persist.schtask", "Scheduled task creation", "MEDIUM", ["T1053.005"],
     r"(?i)schtasks(?:\.exe)?\s+/create", "Creates a scheduled task (persistence / execution)."),
    ("persist.userpath", "Persistence entry points to user-writable path", "HIGH", ["T1053.005", "T1547.001"],
     r"(?i)(?:/tr\s+|/d\s+)\"?[^\"]*\\(?:appdata|temp|users\\public|downloads)\\",
     "The configured program lives in a location any user can write to."),
    ("persist.runkey", "Registry Run key persistence", "MEDIUM", ["T1547.001"],
     r"(?i)reg(?:\.exe)?\s+add\s+.*\\currentversion\\run", "Adds an autostart registry value."),
    ("evasion.rundll32", "rundll32 loading DLL from user-writable path", "HIGH", ["T1218.011"],
     r"(?i)rundll32(?:\.exe)?\s+[\"']?[^,\"']*\\(?:temp|appdata|users\\public|downloads)\\[^,]*\.(?:dll|dat)",
     "Proxy execution of a DLL staged in a user-writable folder."),
    ("tool.certutil", "certutil download/decode", "MEDIUM", ["T1105", "T1140"],
     r"(?i)certutil(?:\.exe)?\s+.*(?:-urlcache|-decode)", "certutil abused as a download/decoder."),
]
_COMPILED = [(k, t, s, m, re.compile(rx), d) for k, t, s, m, rx, d in PATTERNS]


def decode_encoded(b64):
    """Decode a -EncodedCommand blob (UTF-16LE) to text for display. Returns None if not text."""
    try:
        raw = base64.b64decode(b64 + "=" * (-len(b64) % 4), validate=True)
    except Exception:
        return None
    if not raw:
        return None
    half = raw[1::2]
    utf16 = len(raw) % 2 == 0 and half.count(0) / max(1, len(half)) > 0.7
    try:
        text = raw.decode("utf-16-le" if utf16 else "utf-8")
    except UnicodeDecodeError:
        return None
    printable = sum(1 for c in text if c.isprintable() or c in "\r\n\t")
    if not text or printable / len(text) < 0.9:
        return None
    return text[:4000]


def _scan(text, source, seen):
    out = []
    for key, title, sev, techs, rx, desc in _COMPILED:
        m = rx.search(text)
        if m and key not in seen:
            seen.add(key)
            out.append({"key": key, "title": title if source == "command line" else f"{title} (decoded payload)",
                        "severity": sev, "techniques": list(techs), "description": desc,
                        "matched": m.group(0).strip()[:90], "source": source})
    return out


def analyze(command_line, process_name=None):
    cmd = command_line or ""
    flags, seen = [], set()
    is_ps = bool(PS_RE.search(cmd)) or (process_name or "").lower() in ("powershell.exe", "pwsh.exe")
    decoded = None
    m = ENCODED_RE.search(cmd)
    if m:
        decoded = decode_encoded(m.group("b64"))
        flags.append({"key": "ps.encoded", "title": "Encoded PowerShell command", "severity": "HIGH",
                      "techniques": ["T1059.001", "T1027"],
                      "description": "Payload is Base64-encoded, hiding its intent from simple log review.",
                      "matched": "-EncodedCommand <%d chars>" % len(m.group("b64")), "source": "command line"})
        seen.add("ps.encoded")
    flags += _scan(cmd, "command line", seen)
    if decoded:
        flags += _scan(decoded, "decoded payload", seen)
    urls = list(dict.fromkeys(URL_RE.findall(cmd) + (URL_RE.findall(decoded) if decoded else [])))
    if urls:
        flags.append({"key": "url", "title": "URL in command line", "severity": "MEDIUM",
                      "techniques": ["T1105"], "description": "Command references a remote URL.",
                      "matched": urls[0][:90], "source": "command line"})
    techs = list(dict.fromkeys(t for f in flags for t in f["techniques"]))
    return {"command_line": cmd, "is_powershell": is_ps, "flags": flags, "decoded": decoded,
            "urls": urls, "techniques": techs}
