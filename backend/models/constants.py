"""Domain constants shared by the API, services and tests."""

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

STATUSES = ["NEW", "ASSIGNED", "INVESTIGATING", "PENDING", "ESCALATED", "RESOLVED", "CLOSED"]
OPEN_STATUSES = ["NEW", "ASSIGNED", "INVESTIGATING", "PENDING", "ESCALATED"]
DONE_STATUSES = ["RESOLVED", "CLOSED"]

# Allowed case status transitions (spec section 27). Admins may additionally reopen CLOSED cases.
TRANSITIONS = {
    "NEW": ["ASSIGNED", "INVESTIGATING"],
    "ASSIGNED": ["INVESTIGATING", "PENDING"],
    "INVESTIGATING": ["PENDING", "ESCALATED", "RESOLVED"],
    "PENDING": ["INVESTIGATING", "ESCALATED", "RESOLVED"],
    "ESCALATED": ["INVESTIGATING", "RESOLVED"],
    "RESOLVED": ["CLOSED", "INVESTIGATING"],
    "CLOSED": [],
}

VERDICTS = ["TRUE_POSITIVE", "FALSE_POSITIVE", "BENIGN", "NEEDS_INVESTIGATION"]
VERDICT_LABELS = {
    "TRUE_POSITIVE": "True Positive",
    "FALSE_POSITIVE": "False Positive",
    "BENIGN": "Benign",
    "NEEDS_INVESTIGATION": "Needs Investigation",
}

RECOMMENDED_ACTIONS = [
    "Monitor host", "Isolate endpoint", "Disable account", "Reset password", "Block IP",
    "Block domain", "Kill suspicious process", "Collect additional logs", "Escalate to Tier-2",
    "Escalate to Incident Response", "Close as benign", "Continue monitoring",
]

ROLES = ["analyst", "admin"]

EVIDENCE_TYPES = ["Process", "Authentication", "Network", "Correlation", "Threat Intelligence",
                  "Context", "Manual"]

CATEGORIES = ["Execution", "Credential Access", "Malware", "Authentication", "Persistence",
              "Network", "Impact", "Defense Evasion", "Discovery", "Other"]
