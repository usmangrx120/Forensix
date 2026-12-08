# QA CHECKLIST — FORENSIX upgrade (2026-12-07)

Automated suite: `/tmp/qa_forensics.py` (Flask test client, 73 checks) — **73/73 passed**
on 2026-12-07 after fixes. Live spot-checks on the instance after deploy are
recorded at the bottom.

## What was tested (all passing)

- **Public routes (anonymous):** `/`, `/cases`, `/evidence`, `/analysis`,
  `/search`, `/login`, `/register`, `/case/1`, `/evidence/1`, `/analysis/1` → 200.
  Login-required routes (`/modules`, `/files`, `/people`, `/analytics`,
  `/integrity`, `/case/1/timeline`, `/case/1/logs`) → 302 to `/login`.
  `/case/9999` → 404 page.
- **CSRF:** POST without a token → 403.
- **Logins (all 8 demo accounts):** super-admin, admin, lead-investigator,
  investigator (ayesha, bilal, danish), forensic-analyst (hira), student
  (trainee) — all log in with documented passwords.
- **Role enforcement (direct URL + POST):** student → 403 on `/case/new`,
  `/admin`, `/audit-log`, `/config`, `/case/1/evidence/new`, POST case delete;
  investigator → 403 on `/admin`, `/audit-log`, `/config`;
  analyst → 403 on `/case/new`.
- **Case workflow end-to-end (as lead):** create case → invalid transition
  `open → awaiting-court` rejected with an error → valid `open →
  under-investigation` accepted → assign to Ayesha (notification created) →
  add collaboration note → all visible on the case page.
- **Evidence:** create with acquisition fields (method/device/write-blocker
  saved), MD5 auto-filled, SHA-256 format validated, hash verification
  returns MATCH and is recorded, second item created, evidence linked
  (`same-device`) and shown on the detail page, custody entry with purpose
  added, second acquisition record saved.
- **Modules / logs / analysis / people:** disk module created, log entry
  added and searchable, analysis request created then completed by the
  analyst with a written result (notification sent to the requester).
- **Files & EXIF:** real PNG upload → SHA-256/MD5 computed, metadata page
  renders; `.exe` upload rejected with an error.
- **Timeline / exports / PDF:** timeline page combines custody, analysis,
  status, logs and notes; CSV and JSON exports contain the case's evidence;
  PDF report downloads as a valid `%PDF` file.
- **Lab:** station booking created (station marked occupied).
- **Admin:** role change bilal → lead-investigator and back; audit log page
  shows login/role actions; config page loads.
- **Notifications / profile pages:** 200 for a logged-in user.
- **Data preservation:** after the QA case was deleted, seeded data verified
  intact — 7 cases, 19 evidence, ≥34 custody, 9 analysis requests.

## Defects found and fixed during QA

1. **migrate.py users rebuild dropped the original 5 users** — the first
   run failed on the old `analyst` role vs the new CHECK, leaving users in
   `users_old`. Fixed: map `analyst → forensic-analyst` in the copy, added a
   stranded-`users_old` recovery guard, restored the 5 original accounts
   with their original IDs (case `created_by` links intact).
2. **SQLite FK rename trap** — renaming `users` made `cases.created_by`
   point at `users_old`, breaking all case inserts (`no such table:
   main.users_old`). Fixed: `PRAGMA legacy_alter_table = ON` in migrate.py;
   repaired the local DB by rebuilding `cases`, `evidence` and every table
   whose FK pointed at `*_old`; final `PRAGMA foreign_key_check` = zero
   violations.
3. **PDF crash (Unicode)** — fpdf2 core fonts are Latin-1 only; em dashes
   in seeded text raised `FPDFUnicodeEncodingException`. Fixed: `pdf_text()`
   sanitiser on every PDF string.
4. **PDF crash (layout)** — `multi_cell` without `new_x/new_y` left the
   cursor at the right margin (`Not enough horizontal space…`). Fixed: all
   `multi_cell` calls now pass `new_x="LMARGIN", new_y="NEXT"`.
5. **QA script bug (not the app):** login-required GETs expected 200 while
   anonymous (correct behaviour is 302); hardcoded IDs broke after crashed
   runs left QA rows behind — script now looks IDs up in the DB.

## Not fully verified (manual, needs a human eye)

- Visual layout / responsive behaviour on a real phone and tablet (CSS is
  responsive with breakpoints at 900px/700px; not screenshot-tested).
- Dark/light toggle persistence across a real browser session (toggle code
  present in `base.html`, exercised only via the profile form).
- PDF visual layout (file is valid and opens; page layout not eyeballed).

## Live verification on the instance (2026-12-07, after deploy)

- `sudo systemctl restart digital-forensics` → service `active`.
- Public home `http://3.26.226.123:5007/` → 200; login page title
  “Log in — FORENSIX”; `/case/9999` → 404.
- Logged in as admin on the live instance: dashboard shows “Welcome back”;
  `/admin`, `/audit-log`, `/analytics`, `/integrity`, `/modules`, `/labs`,
  `/case/1/timeline` → all 200 with expected content.
- `/case/1/report.pdf` → 200, valid `%PDF`, 2,654 bytes.
- `/case/1/export.csv` → 200, contains EV-0001 (3 evidence rows + header);
  `/case/1/export.json` → 200, contains EV-0001.
- Trainee login → `/admin` → **403** (role enforcement live).
- Super Admin, Lead Investigator and Forensic Analyst logins → 200
  “Welcome back” on the live instance.
- Server `migrate.py` output: 8 users, 7 cases, 19 evidence, 34 custody,
  9 analysis — no data wiped; `PRAGMA foreign_key_check` clean.
- `journalctl -u digital-forensics` (last 5 min after restart): no errors
  or tracebacks.
- Server migration note: the first server run of the old `migrate.py`
  failed mid-rebuild (FK trap on dropping `users_old`); the fixed
  `migrate.py` (FK enforcement off during the swap + generic FK repair +
  stranded-`users_old` recovery) recovered the 5 original users and
  completed cleanly on the second run. The same fix was applied to the
  local DB and re-tested (73/73).
