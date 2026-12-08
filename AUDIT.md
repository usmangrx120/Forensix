# AUDIT — Digital Forensics Management System (2026-12-07)

Live: http://3.26.226.123:5007 (port 5007, service digital-forensics). Stack: Flask + SQLite + Jinja + plain CSS. app.py 841 lines, 27 routes, schema.sql 78 lines, seed.py 376 lines.

## What is already good (keep, do not break)
- Passwords are hashed with werkzeug `generate_password_hash` / `check_password_hash` (users table has `password_hash`).
- `PRAGMA foreign_keys = ON` is set — but see below, the schema declares no FKs.
- Backend `admin_required` decorator exists and guards /admin routes (aborts 403). Extend this pattern to all roles.
- Parameterised queries (`?` placeholders) throughout — no string-built SQL seen.
- Seeded demo data is real and coherent: 7 cases, 19 evidence items with SHA-256 hashes, 34 custody entries, 9 analysis requests.

## Gaps found (fix in the upgrade)
1. **No CSRF protection anywhere** (0 matches for "csrf" in app.py and all templates). Add a per-session token, validate on every POST.
2. **Hardcoded secret key**: `app.config["SECRET_KEY"] = "digital-forensics-secret-key"`. Move to env var with a generated persisted fallback; document admin setup.
3. **Zero FOREIGN KEY declarations in schema.sql** (grep count 0). Add real FKs (evidence.case_id → cases, custody.evidence_id → evidence, analysis.case_id/evidence_id, etc.) and enforce with the existing PRAGMA.
4. **RBAC is partial**: users have a `role` column and an admin role-management page, but most routes check only login (or admin). Add full role hierarchy (Super Admin, Admin, Lead Investigator, Investigator, Forensic Analyst, Student/Trainee) with backend decorators per route and per-role dashboards.
5. **Sessions unhardened**: no PERMANENT_SESSION_LIFETIME, no cookie flags. Harden.
6. **No audit logging table** — custody is an audit trail for evidence only; there is no app-wide audit log (logins, role changes, deletions).
7. **No hashing beyond SHA-256** — MD5 hashing and automatic hash verification / integrity checks are missing.
8. **Design**: 108-line plain CSS, system-ui font, top nav only. Needs full enterprise redesign: sidebar, dark navy/graphite/electric-blue identity, dark/light mode, real charts from DB data.
9. **Missing modules** (per upgrade brief): disk/memory/mobile/network forensics modules, file metadata & EXIF, browser-history & log analysis, timeline reconstruction, evidence correlation, PDF report generation, suspect/victim profiles, case assignment & collaboration, lab management, evidence export, notifications/activity feed, global search, sorting + pagination on all tables.
10. **No file-upload handling yet** — if evidence attachments are added, enforce whitelist, size limit, safe filenames, storage outside the web root.

## Data to preserve
- Existing SQLite DB (`forensics.db`) and all seeded rows. Migrate with ALTER TABLE / new tables; never wipe. Seed additions must be idempotent.
- Existing demo logins must keep working (admin admin@forensics.local / admin123; investigators/analysts ayesha@, bilal@, hira@, danish@student.uol.edu.pk / student123).
