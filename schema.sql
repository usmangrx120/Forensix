-- FORENSIX — Digital Forensics Management System — database schema
-- Run with:  sqlite3 forensics.db < schema.sql
-- (app.py and seed.py do this automatically when the database is missing)
-- Every relationship is a real FOREIGN KEY; enforce with PRAGMA foreign_keys = ON.

CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT NOT NULL,
    email         TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'investigator'
                  CHECK (role IN ('super-admin', 'admin', 'lead-investigator',
                                  'investigator', 'forensic-analyst', 'student')),
    is_admin      INTEGER NOT NULL DEFAULT 0,
    theme         TEXT NOT NULL DEFAULT 'dark' CHECK (theme IN ('dark', 'light'))
);

CREATE TABLE IF NOT EXISTS cases (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    case_number      TEXT NOT NULL UNIQUE,
    title            TEXT NOT NULL,
    type             TEXT NOT NULL CHECK (type IN ('phishing', 'ransomware', 'data-theft',
                                                   'mobile-device', 'financial-fraud',
                                                   'unauthorised-access', 'other')),
    status           TEXT NOT NULL DEFAULT 'open'
                     CHECK (status IN ('open', 'under-investigation', 'analysis',
                                       'awaiting-court', 'closed')),
    lead_investigator TEXT NOT NULL,
    description      TEXT NOT NULL,
    opened_date      TEXT NOT NULL,
    closed_date      TEXT,
    created_by       INTEGER NOT NULL,
    assigned_to      INTEGER,
    priority         TEXT NOT NULL DEFAULT 'medium'
                     CHECK (priority IN ('low', 'medium', 'high', 'critical')),
    created_at       TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (created_by) REFERENCES users(id),
    FOREIGN KEY (assigned_to) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS evidence (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id          INTEGER NOT NULL,
    evidence_id      TEXT NOT NULL UNIQUE,
    type             TEXT NOT NULL CHECK (type IN ('disk-image', 'mobile-device', 'email',
                                                   'log-file', 'usb-drive', 'document',
                                                   'network-capture', 'memory-dump', 'other')),
    description      TEXT NOT NULL,
    hash_value       TEXT NOT NULL,
    md5_hash         TEXT,
    hash_algorithm   TEXT NOT NULL DEFAULT 'SHA-256',
    storage_location TEXT NOT NULL,
    status           TEXT NOT NULL DEFAULT 'collected'
                     CHECK (status IN ('collected', 'in-analysis', 'in-storage',
                                       'returned', 'destroyed')),
    collected_by     TEXT NOT NULL,
    collected_date   TEXT NOT NULL,
    created_at       TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (case_id) REFERENCES cases(id)
);

CREATE TABLE IF NOT EXISTS custody_log (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id  INTEGER NOT NULL,
    handler      TEXT NOT NULL,
    action       TEXT NOT NULL CHECK (action IN ('collected', 'transferred', 'checked-out',
                                                 'checked-in', 'analysed', 'returned',
                                                 'sealed', 'unsealed')),
    note         TEXT,
    purpose      TEXT,
    logged_at    TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (evidence_id) REFERENCES evidence(id)
);

CREATE TABLE IF NOT EXISTS analysis_requests (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id      INTEGER NOT NULL,
    evidence_id  INTEGER,
    requested_by TEXT NOT NULL,
    analysis_type TEXT NOT NULL CHECK (analysis_type IN ('malware-analysis', 'disk-forensics',
                                                         'memory-forensics', 'network-analysis',
                                                         'email-header-analysis', 'mobile-forensics',
                                                         'timeline-reconstruction', 'other')),
    description  TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'pending'
                 CHECK (status IN ('pending', 'in-progress', 'completed', 'rejected')),
    result       TEXT,
    requested_at TEXT NOT NULL DEFAULT (datetime('now')),
    completed_at TEXT,
    FOREIGN KEY (case_id) REFERENCES cases(id),
    FOREIGN KEY (evidence_id) REFERENCES evidence(id)
);

-- ---- upgrade tables -------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER,
    user_name  TEXT NOT NULL DEFAULT 'anonymous',
    action     TEXT NOT NULL,
    detail     TEXT,
    target_type TEXT,
    target_id  INTEGER,
    ip_address TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS case_notes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id    INTEGER NOT NULL,
    user_id    INTEGER,
    author     TEXT NOT NULL,
    note       TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (case_id) REFERENCES cases(id),
    FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS case_assignments (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id     INTEGER NOT NULL,
    user_id     INTEGER NOT NULL,
    assigned_by INTEGER,
    assigned_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (case_id) REFERENCES cases(id),
    FOREIGN KEY (user_id) REFERENCES users(id),
    FOREIGN KEY (assigned_by) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS case_status_history (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id    INTEGER NOT NULL,
    old_status TEXT NOT NULL,
    new_status TEXT NOT NULL,
    changed_by TEXT NOT NULL,
    changed_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (case_id) REFERENCES cases(id)
);

CREATE TABLE IF NOT EXISTS evidence_acquisition (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id   INTEGER NOT NULL,
    method        TEXT,
    device        TEXT,
    write_blocker TEXT,
    acquired_by   TEXT,
    acquired_at   TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (evidence_id) REFERENCES evidence(id)
);

CREATE TABLE IF NOT EXISTS hash_verifications (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id  INTEGER NOT NULL,
    verified_by  TEXT NOT NULL,
    result       TEXT NOT NULL CHECK (result IN ('match', 'mismatch', 'error')),
    detail       TEXT,
    verified_at  TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (evidence_id) REFERENCES evidence(id)
);

CREATE TABLE IF NOT EXISTS evidence_links (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id INTEGER NOT NULL,
    linked_id   INTEGER NOT NULL,
    relation    TEXT NOT NULL DEFAULT 'other',
    created_at  TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE (evidence_id, linked_id),
    FOREIGN KEY (evidence_id) REFERENCES evidence(id),
    FOREIGN KEY (linked_id) REFERENCES evidence(id)
);

CREATE TABLE IF NOT EXISTS forensic_modules (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id     INTEGER NOT NULL,
    evidence_id INTEGER,
    module_type TEXT NOT NULL CHECK (module_type IN ('disk', 'memory', 'mobile', 'network')),
    title       TEXT NOT NULL,
    details     TEXT,
    status      TEXT NOT NULL DEFAULT 'pending'
                CHECK (status IN ('pending', 'in-progress', 'completed')),
    created_by  TEXT,
    created_at  TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (case_id) REFERENCES cases(id),
    FOREIGN KEY (evidence_id) REFERENCES evidence(id)
);

CREATE TABLE IF NOT EXISTS file_uploads (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id       INTEGER NOT NULL,
    evidence_id   INTEGER,
    original_name TEXT NOT NULL,
    stored_name   TEXT NOT NULL,
    size_bytes    INTEGER NOT NULL,
    file_type     TEXT,
    sha256        TEXT NOT NULL,
    md5           TEXT NOT NULL,
    metadata_json TEXT,
    uploaded_by   TEXT,
    uploaded_at   TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (case_id) REFERENCES cases(id),
    FOREIGN KEY (evidence_id) REFERENCES evidence(id)
);

CREATE TABLE IF NOT EXISTS log_entries (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id    INTEGER NOT NULL,
    entry_time TEXT,
    source     TEXT NOT NULL,
    event      TEXT NOT NULL,
    details    TEXT,
    added_by   TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (case_id) REFERENCES cases(id)
);

CREATE TABLE IF NOT EXISTS people (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL,
    person_type TEXT NOT NULL CHECK (person_type IN ('suspect', 'victim', 'investigator',
                                                     'witness', 'other')),
    contact     TEXT,
    notes       TEXT,
    created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS case_people (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id      INTEGER NOT NULL,
    person_id    INTEGER NOT NULL,
    role_in_case TEXT NOT NULL DEFAULT 'other',
    UNIQUE (case_id, person_id),
    FOREIGN KEY (case_id) REFERENCES cases(id),
    FOREIGN KEY (person_id) REFERENCES people(id)
);

CREATE TABLE IF NOT EXISTS lab_stations (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    name     TEXT NOT NULL,
    location TEXT,
    status   TEXT NOT NULL DEFAULT 'available'
             CHECK (status IN ('available', 'occupied', 'maintenance'))
);

CREATE TABLE IF NOT EXISTS lab_equipment (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT NOT NULL,
    category   TEXT,
    serial     TEXT,
    station_id INTEGER,
    status     TEXT NOT NULL DEFAULT 'available'
               CHECK (status IN ('available', 'in-use', 'maintenance', 'retired')),
    FOREIGN KEY (station_id) REFERENCES lab_stations(id)
);

CREATE TABLE IF NOT EXISTS lab_bookings (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    station_id INTEGER NOT NULL,
    case_id    INTEGER NOT NULL,
    booked_by  TEXT NOT NULL,
    start_time TEXT NOT NULL,
    end_time   TEXT,
    purpose    TEXT,
    status     TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'cancelled')),
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (station_id) REFERENCES lab_stations(id),
    FOREIGN KEY (case_id) REFERENCES cases(id)
);

CREATE TABLE IF NOT EXISTS notifications (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL,
    title      TEXT NOT NULL,
    message    TEXT,
    link       TEXT,
    is_read    INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS system_config (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL DEFAULT ''
);
