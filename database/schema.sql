-- SOCAssist database schema (SQLite). All timestamps are ISO-8601 UTC text.
-- Event tables reference hosts/users by natural key (hostname / username) so that
-- telemetry can be correlated even when the asset is not in the directory yet.

CREATE TABLE IF NOT EXISTS analysts (            -- people who log in to SOCAssist
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE,
    full_name     TEXT NOT NULL,
    email         TEXT,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('analyst', 'admin')),
    active        INTEGER NOT NULL DEFAULT 1,
    last_login    TEXT,
    created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (               -- monitored directory users (employees, service accounts)
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    username   TEXT NOT NULL UNIQUE,
    full_name  TEXT,
    department TEXT,
    email      TEXT,
    title      TEXT,
    status     TEXT NOT NULL DEFAULT 'active',
    last_login TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hosts (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    hostname         TEXT NOT NULL UNIQUE,
    ip_address       TEXT NOT NULL,
    operating_system TEXT,
    role             TEXT,
    status           TEXT NOT NULL DEFAULT 'online',
    last_seen        TEXT,
    logged_in_user   TEXT,
    security_status  TEXT                      -- JSON object (edr, antivirus, firewall, patch level)
);

CREATE TABLE IF NOT EXISTS alerts (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id            TEXT NOT NULL UNIQUE,
    title               TEXT NOT NULL,
    description         TEXT,
    severity            TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
    detection_rule      TEXT,
    category            TEXT,
    timestamp           TEXT NOT NULL,
    source_ip           TEXT,
    destination_ip      TEXT,
    host                TEXT,
    username            TEXT,
    process             TEXT,
    command_line        TEXT,
    event_id            INTEGER,
    log_source          TEXT,
    mitre_technique     TEXT,
    status              TEXT NOT NULL DEFAULT 'NEW'
        CHECK (status IN ('NEW', 'ASSIGNED', 'INVESTIGATING', 'PENDING', 'ESCALATED', 'RESOLVED', 'CLOSED')),
    assigned_analyst_id INTEGER REFERENCES analysts(id),
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_host ON alerts(host);
CREATE INDEX IF NOT EXISTS idx_alerts_user ON alerts(username);
CREATE INDEX IF NOT EXISTS idx_alerts_src ON alerts(source_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_dst ON alerts(destination_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);

CREATE TABLE IF NOT EXISTS processes (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    host         TEXT NOT NULL,
    process_name TEXT NOT NULL,
    pid          INTEGER NOT NULL,
    parent_process TEXT,
    parent_pid   INTEGER,
    command_line TEXT,
    user         TEXT,
    timestamp    TEXT NOT NULL,                -- process start time
    end_time     TEXT
);
CREATE INDEX IF NOT EXISTS idx_proc_host ON processes(host, timestamp);
CREATE INDEX IF NOT EXISTS idx_proc_user ON processes(user);

CREATE TABLE IF NOT EXISTS authentication_events (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id       INTEGER,                    -- Windows Security event id (4624, 4625, ...)
    username       TEXT,
    source_ip      TEXT,
    host           TEXT,
    auth_type      TEXT,                       -- Interactive, Network, RemoteInteractive (RDP), ...
    event_type     TEXT,                       -- LOGON, FAILED_LOGON, LOGOFF, ...
    status         TEXT NOT NULL CHECK (status IN ('SUCCESS', 'FAILURE')),
    failure_reason TEXT,
    timestamp      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_user ON authentication_events(username, timestamp);
CREATE INDEX IF NOT EXISTS idx_auth_host ON authentication_events(host, timestamp);
CREATE INDEX IF NOT EXISTS idx_auth_ip ON authentication_events(source_ip, timestamp);

CREATE TABLE IF NOT EXISTS network_events (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    host           TEXT,
    source_ip      TEXT,
    destination_ip TEXT,
    port           INTEGER,
    protocol       TEXT,
    domain         TEXT,
    process        TEXT,
    pid            INTEGER,
    username       TEXT,
    status         TEXT,
    bytes_out      INTEGER,
    timestamp      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_net_host ON network_events(host, timestamp);
CREATE INDEX IF NOT EXISTS idx_net_dst ON network_events(destination_ip);

CREATE TABLE IF NOT EXISTS threat_intelligence (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    indicator      TEXT NOT NULL UNIQUE,       -- IP address or domain (lower case)
    indicator_type TEXT NOT NULL DEFAULT 'ip',
    reputation     TEXT NOT NULL DEFAULT 'unknown'
        CHECK (reputation IN ('malicious', 'suspicious', 'benign', 'unknown')),
    confidence     INTEGER,
    country        TEXT,
    asn            TEXT,
    isp            TEXT,
    abuse_reports  INTEGER DEFAULT 0,
    malware_reports INTEGER DEFAULT 0,
    last_reported  TEXT,
    labels         TEXT,                       -- JSON list
    source         TEXT NOT NULL DEFAULT 'local',
    updated_at     TEXT
);

CREATE TABLE IF NOT EXISTS ti_sources (         -- API keys are NEVER stored here, only the env var name
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL UNIQUE,
    type        TEXT NOT NULL CHECK (type IN ('local', 'abuseipdb')),
    enabled     INTEGER NOT NULL DEFAULT 1,
    api_key_env TEXT,
    timeout_sec INTEGER NOT NULL DEFAULT 3,
    created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS severity_rules (     -- admin-configurable "severity floor" rules
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT NOT NULL,
    field      TEXT NOT NULL,
    operator   TEXT NOT NULL CHECK (operator IN ('contains', 'equals', 'regex')),
    value      TEXT NOT NULL,
    severity   TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
    enabled    INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,                  -- JSON
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS investigations (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id             TEXT NOT NULL UNIQUE,  -- INV-2026-000127
    alert_id            TEXT NOT NULL REFERENCES alerts(alert_id),
    analyst_id          INTEGER NOT NULL REFERENCES analysts(id),
    status              TEXT NOT NULL DEFAULT 'INVESTIGATING'
        CHECK (status IN ('NEW', 'ASSIGNED', 'INVESTIGATING', 'PENDING', 'ESCALATED', 'RESOLVED', 'CLOSED')),
    severity            TEXT NOT NULL,
    verdict             TEXT CHECK (verdict IS NULL OR verdict IN
                            ('TRUE_POSITIVE', 'FALSE_POSITIVE', 'BENIGN', 'NEEDS_INVESTIGATION')),
    verdict_note        TEXT,
    verdict_by          INTEGER REFERENCES analysts(id),
    verdict_at          TEXT,
    findings            TEXT NOT NULL DEFAULT '',
    recommended_actions TEXT NOT NULL DEFAULT '[]',   -- JSON list
    action_notes        TEXT NOT NULL DEFAULT '',
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL,
    closed_at           TEXT
);
CREATE INDEX IF NOT EXISTS idx_inv_alert ON investigations(alert_id);
CREATE INDEX IF NOT EXISTS idx_inv_status ON investigations(status);

CREATE TABLE IF NOT EXISTS evidence (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id INTEGER NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    evidence_type    TEXT NOT NULL,
    description      TEXT NOT NULL,
    source           TEXT,
    timestamp        TEXT,
    severity         TEXT,
    indicator_key    TEXT,                     -- engine indicator this evidence came from (NULL = manual)
    added_by         INTEGER REFERENCES analysts(id),
    created_at       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_evidence_inv ON evidence(investigation_id);

CREATE TABLE IF NOT EXISTS notes (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id INTEGER NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    analyst_id       INTEGER NOT NULL REFERENCES analysts(id),
    note             TEXT NOT NULL,
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS note_history (        -- edit history for analyst notes
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    note_id       INTEGER NOT NULL REFERENCES notes(id) ON DELETE CASCADE,
    previous_text TEXT NOT NULL,
    edited_by     INTEGER REFERENCES analysts(id),
    edited_at     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (           -- who did what, when
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT NOT NULL,
    actor       TEXT,
    actor_role  TEXT,
    action      TEXT NOT NULL,
    target_type TEXT,
    target_id   TEXT,
    details     TEXT,                          -- JSON
    ip_address  TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts);
