"""
migrate.py — upgrade an existing forensics.db to the new schema WITHOUT
wiping any data. Safe to run repeatedly (idempotent).

Run:  python3 migrate.py
- Creates all new tables (CREATE TABLE IF NOT EXISTS from schema.sql).
- Adds missing columns (evidence.md5_hash, cases.assigned_to/priority,
  users.theme, custody_log.purpose).
- Rebuilds the users table so the role CHECK accepts all six roles, and
  renames the legacy 'analyst' role to 'forensic-analyst'.
- Backfills md5_hash for existing evidence as md5(recorded SHA-256) — the
  recorded-hash fingerprint used by the integrity checker when no source
  file is attached.
- Adds demo accounts for every role (INSERT OR IGNORE) and seeds lab
  stations/equipment, people, modules and log entries only when empty.
"""
import hashlib
import os
import sqlite3

from werkzeug.security import generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "forensics.db")


def col_exists(db, table, col):
    return any(r[1] == col for r in db.execute(f"PRAGMA table_info({table})"))


def migrate():
    db = sqlite3.connect(DB_PATH)
    db.execute("PRAGMA foreign_keys = ON")
    # CRITICAL: without legacy_alter_table, renaming users/cases makes SQLite
    # rewrite every other table's FK to point at the renamed (soon dropped)
    # table — that silently breaks inserts. Keep references on the real names.
    db.execute("PRAGMA legacy_alter_table = ON")
    with open(os.path.join(BASE_DIR, "schema.sql")) as f:
        db.executescript(f.read())
    db.commit()

    # --- users rebuild, done with FK enforcement OFF: renaming a table makes
    # SQLite rewrite every other table's FK to point at the renamed table
    # (legacy_alter_table does NOT reliably prevent this), so the drop of
    # users_old would fail and inserts would break. We swap with FK off and
    # then repair every FK reference with a generic rebuild (below).
    db.execute("PRAGMA foreign_keys = OFF")
    db.execute("PRAGMA legacy_alter_table = ON")

    # --- safety: recover from a previously interrupted users rebuild
    stranded = db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='users_old'"
    ).fetchone()
    if stranded:
        db.execute("DELETE FROM users WHERE email NOT IN "
                   "(SELECT email FROM users_old)")
        db.execute(
            "INSERT OR REPLACE INTO users (id, name, email, password_hash, role, is_admin) "
            "SELECT id, name, email, password_hash, "
            "CASE WHEN role = 'analyst' THEN 'forensic-analyst' ELSE role END, "
            "is_admin FROM users_old")
        db.execute("DROP TABLE users_old")
        db.commit()
        print("Recovered users from an interrupted earlier rebuild.")

    # --- widen the users role CHECK (old DBs only allow admin/investigator/analyst)
    sql = db.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='users'"
    ).fetchone()[0]
    if "super-admin" not in sql:
        db.execute("ALTER TABLE users RENAME TO users_old")
        db.execute("""CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'investigator'
                 CHECK (role IN ('super-admin', 'admin', 'lead-investigator',
                                 'investigator', 'forensic-analyst', 'student')),
            is_admin INTEGER NOT NULL DEFAULT 0,
            theme TEXT NOT NULL DEFAULT 'dark'
                 CHECK (theme IN ('dark', 'light')))""")
        db.execute(
            "INSERT INTO users (id, name, email, password_hash, role, is_admin) "
            "SELECT id, name, email, password_hash, "
            "CASE WHEN role = 'analyst' THEN 'forensic-analyst' ELSE role END, "
            "is_admin FROM users_old")
        db.execute("DROP TABLE users_old")
        db.commit()
        print("users table rebuilt with the six-role CHECK.")

    # --- generic FK repair: any table whose stored SQL still points at a
    # renamed-then-dropped table (users_old / cases_old) is rebuilt with the
    # reference corrected, preserving all rows. (Covers cases.created_by,
    # audit_log/case_notes/case_assignments/notifications.user_id, and any
    # table pointing at a renamed cases table.)
    bad = [r for r in db.execute(
        "SELECT name, sql FROM sqlite_master WHERE type = 'table' "
        "AND (sql LIKE '%users_old%' OR sql LIKE '%cases_old%')")]
    for name, table_sql in bad:
        fixed = table_sql.replace("users_old", "users").replace("cases_old", "cases")
        cols = [r[1] for r in db.execute(f"PRAGMA table_info({name})")]
        collist = ", ".join(cols)
        tmp = name + "_fkfix"
        db.execute(f"ALTER TABLE {name} RENAME TO {tmp}")
        db.execute(fixed)
        db.execute(f"INSERT INTO {name} ({collist}) SELECT {collist} FROM {tmp}")
        db.execute(f"DROP TABLE {tmp}")
        print(f"Rebuilt {name}: FK reference corrected.")
    db.commit()
    db.execute("PRAGMA foreign_keys = ON")
    violations = db.execute("PRAGMA foreign_key_check").fetchall()
    if violations:
        print("WARNING: remaining FK violations:", violations)
    else:
        print("FK check clean.")

    # --- missing columns on existing tables
    for table, col, ddl in (
            ("users", "theme", "TEXT NOT NULL DEFAULT 'dark'"),
            ("evidence", "md5_hash", "TEXT"),
            ("cases", "assigned_to", "INTEGER"),
            ("cases", "priority", "TEXT NOT NULL DEFAULT 'medium'"),
            ("custody_log", "purpose", "TEXT")):
        if not col_exists(db, table, col):
            db.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")
            print(f"Added {table}.{col}")

    # --- legacy role rename (login/password unchanged)
    db.execute("UPDATE users SET role = 'forensic-analyst' WHERE role = 'analyst'")
    db.execute("UPDATE users SET is_admin = 1 WHERE role IN ('admin', 'super-admin')")

    # --- backfill md5 fingerprints for existing evidence
    n = 0
    for row in db.execute("SELECT id, hash_value FROM evidence "
                          "WHERE md5_hash IS NULL OR md5_hash = ''"):
        db.execute("UPDATE evidence SET md5_hash = ? WHERE id = ?",
                   (hashlib.md5(row[1].encode()).hexdigest(), row[0]))
        n += 1
    if n:
        print(f"Backfilled md5_hash for {n} evidence items.")

    # --- demo accounts for every role (idempotent)
    demo_users = [
        ("Super Admin", "super@forensics.local", "super123", "super-admin", 1),
        ("Lead Investigator", "lead@student.uol.edu.pk", "student123",
         "lead-investigator", 0),
        ("Trainee Student", "trainee@student.uol.edu.pk", "student123", "student", 0),
    ]
    for name, email, password, role, is_admin in demo_users:
        db.execute(
            "INSERT OR IGNORE INTO users (name, email, password_hash, role, is_admin) "
            "VALUES (?, ?, ?, ?, ?)",
            (name, email, generate_password_hash(password), role, is_admin))

    # --- default system config
    for key, value in (
            ("lab_name", "FORENSIX Digital Forensics Lab"),
            ("evidence_retention_days", "365"),
            ("max_upload_mb", "16"),
            ("require_write_blocker", "yes"),
            ("announcement", "")):
        db.execute("INSERT OR IGNORE INTO system_config (key, value) VALUES (?, ?)",
                   (key, value))

    # --- lab stations + equipment (only when the lab is empty)
    if db.execute("SELECT COUNT(*) FROM lab_stations").fetchone()[0] == 0:
        stations = [("Bench A — Disk Lab", "Room 101, Bench A"),
                    ("Bench B — Mobile Lab", "Room 101, Bench B"),
                    ("Bench C — Network Lab", "Room 102, Bench C")]
        for name, loc in stations:
            db.execute("INSERT INTO lab_stations (name, location) VALUES (?, ?)",
                       (name, loc))
        equipment = [
            ("Tableau T8u Write Blocker", "Write blocker", "TB-8U-0142", 1),
            ("Tableau T8u Write Blocker", "Write blocker", "TB-8U-0143", 2),
            ("Cellebrite UFED Touch 2", "Mobile extraction", "UFED-2210", 2),
            ("FTK Imager Workstation", "Imaging workstation", "FTK-WS-03", 1),
            ("Wireshark Capture Rig", "Network capture", "WS-CAP-01", 3),
        ]
        for name, cat, serial, station in equipment:
            db.execute(
                "INSERT INTO lab_equipment (name, category, serial, station_id) "
                "VALUES (?, ?, ?, ?)", (name, cat, serial, station))
        print("Seeded 3 lab stations and 5 equipment items.")

    # --- people (only when empty)
    if db.execute("SELECT COUNT(*) FROM people").fetchone()[0] == 0:
        people = [
            ("Unknown Sender (phishing)", "suspect", "—",
             "Operator of the spoofed CFO mailbox in case FR-2026-001."),
            ("Finance Staff — Victim Group", "victim", "finance@uol.edu.pk",
             "Twelve staff who received the phishing mail; two clicked the link."),
            ("Library Server Admin", "witness", "—",
             "First to notice the ransomware encryption on the library server."),
            ("Exam Hall Invigilator", "witness", "—",
             "Seized the mobile device during the final exam."),
        ]
        for name, ptype, contact, notes in people:
            db.execute(
                "INSERT INTO people (name, person_type, contact, notes) "
                "VALUES (?, ?, ?, ?)", (name, ptype, contact, notes))
        links = [(1, 1, "suspect"), (1, 2, "victim"), (2, 3, "witness"),
                 (4, 4, "witness")]
        for case_id, person_id, role in links:
            db.execute(
                "INSERT OR IGNORE INTO case_people (case_id, person_id, role_in_case) "
                "VALUES (?, ?, ?)", (case_id, person_id, role))
        print("Seeded 4 people linked to cases.")

    # --- forensic modules (only when empty)
    if db.execute("SELECT COUNT(*) FROM forensic_modules").fetchone()[0] == 0:
        modules = [
            (1, 2, "disk", "Workstation image examination",
             "E01 image of FIN-WS-04 mounted read-only; payload search in progress.",
             "in-progress", "Hira Fatima"),
            (2, 4, "disk", "Ransomware family identification",
             "Encrypted files + ransom note analysed; LockBit-style variant.",
             "completed", "Hira Fatima"),
            (2, 5, "memory", "RAM dump analysis",
             "16 GB capture: ransomware process, injected code, C2 address found.",
             "completed", "Hira Fatima"),
            (4, 10, "mobile", "Full mobile extraction",
             "Messages, deleted chats, call records and photos from the seized phone.",
             "in-progress", "Hira Fatima"),
            (6, 16, "network", "Firewall PCAP analysis",
             "Three nights of unauthorised logins traced to the unknown IP.",
             "in-progress", "Bilal Ahmed"),
        ]
        for case_id, ev_id, mtype, title, details, status, by in modules:
            db.execute(
                "INSERT INTO forensic_modules (case_id, evidence_id, module_type, "
                "title, details, status, created_by) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (case_id, ev_id, mtype, title, details, status, by))
        print("Seeded 5 forensic module records.")

    # --- log entries (only when empty)
    if db.execute("SELECT COUNT(*) FROM log_entries").fetchone()[0] == 0:
        logs = [
            (1, "2026-11-02 09:41:00", "mail-server", "login",
             "finance-user-07 logged in from the cloned CFO page IP.", "Ayesha Khan"),
            (1, "2026-11-02 09:43:00", "mail-server", "mailbox-rule-created",
             "Forwarding rule created sending finance mail to an external address.",
             "Ayesha Khan"),
            (6, "2026-11-23 03:12:00", "auth-log", "failed-login",
             "Unknown IP 185.220.101.4 failed 6 logins on the records server.",
             "Bilal Ahmed"),
            (6, "2026-11-24 03:05:00", "auth-log", "login",
             "Unknown IP 185.220.101.4 logged in successfully at 03:05.", "Bilal Ahmed"),
            (6, "2026-11-24 03:20:00", "firewall", "page-view",
             "Attacker viewed student record pages without permission.", "Hira Fatima"),
        ]
        for case_id, when, source, event, details, by in logs:
            db.execute(
                "INSERT INTO log_entries (case_id, entry_time, source, event, "
                "details, added_by) VALUES (?, ?, ?, ?, ?, ?)",
                (case_id, when, source, event, details, by))
        print("Seeded 5 log entries.")

    db.commit()
    users = db.execute("SELECT email, role FROM users ORDER BY id").fetchall()
    print("Users now:", [(u[0], u[1]) for u in users])
    print("Counts:",
          "cases", db.execute("SELECT COUNT(*) FROM cases").fetchone()[0],
          "| evidence", db.execute("SELECT COUNT(*) FROM evidence").fetchone()[0],
          "| custody", db.execute("SELECT COUNT(*) FROM custody_log").fetchone()[0],
          "| analysis", db.execute("SELECT COUNT(*) FROM analysis_requests").fetchone()[0])
    db.close()
    print("Migration complete — no data was wiped.")


if __name__ == "__main__":
    migrate()
