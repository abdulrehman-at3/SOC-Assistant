"""Entity extraction: turn an alert into the pivots used for evidence collection."""
import re
from urllib.parse import urlparse

from ..utils import classify_ip
from .command_analysis import URL_RE

_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def extract_entities(alert):
    text = " ".join(str(alert.get(k) or "") for k in ("command_line", "description"))
    urls = list(dict.fromkeys(URL_RE.findall(text)))
    ips = [ip for ip in dict.fromkeys(_IPV4.findall(text)) if classify_ip(ip)["valid"]]
    domains = []
    for u in urls:
        host = urlparse(u).hostname
        if host and host not in domains:
            domains.append(host)
    return {
        "user": alert.get("username"),
        "host": alert.get("host"),
        "source_ip": alert.get("source_ip"),
        "destination_ip": alert.get("destination_ip"),
        "process": alert.get("process"),
        "command_line": alert.get("command_line"),
        "timestamp": alert.get("timestamp"),
        "iocs": {"urls": urls, "ips": ips, "domains": domains},
    }
