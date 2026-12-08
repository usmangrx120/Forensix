# FORENSIX — Digital Forensics Management System

A production-style web platform for a university digital-forensics lab:
investigators open **cases**, log **evidence** with SHA-256 + MD5 hashes and
a complete **chain-of-custody log**, send items to the lab with **analysis
requests**, and watch it all on a **real-data dashboard** with server-rendered
charts. Every handover, login, role change, edit and deletion is written to
an **app-wide audit log**.

Built for **Malik Usman (SAP 70190489)** as the web version of his FORENSIX
digital-forensics idea.

**Stack:** Python Flask + SQLite (plain `sqlite3`, no ORM) + Jinja templates +
vanilla CSS. No frontend framework, no external APIs for core features —
charts are server-rendered SVG, PDFs are generated with fpdf2, EXIF is read
with Pillow.

**Live:** http://3.26.226.123:5007 (port 5007, systemd service
`digital-forensics`)

## Project structure

```
digital-forensics/
├── app.py               # the whole web app: routes, auth, RBAC, CSRF, cases,
│                        # evidence, custody, analysis, modules, files/EXIF,
│                        # logs, timeline, people, lab, exports, PDF, audit
├── schema.sql           # database tables with real FOREIGN KEYs
├── seed.py              # demo data (8 users, 7 cases, 19 evidence items,
│                        # 34 custody entries, 9 analysis requests)
├── migrate.py           # idempotent upgrade for an existing forensics.db —
│                        # NEVER wipes data; run it on the server, not seed.py
├── forensics.db         # SQLite database (created by seed.py / migrate.py)
├── uploads/             # uploaded files (outside the web root, hashed)
├── .secret_key          # generated persisted SECRET_KEY fallback (0600)
├── QA-CHECKLIST.md      # what was tested and what was fixed
├── static/style.css     # enterprise theme: dark navy / graphite / electric
│                        # blue, sidebar, dark + light mode, responsive
└── templates/           # dashboard, cases, evidence, custody, analysis,
                         # modules, files, logs, timeline, people, lab,
                         # analytics, integrity, audit, notifications,
                         # profile, config, admin, auth, errors
```

## Roles (backend-enforced — not just hidden buttons)

| Role | Email | Password | Can do |
| --- | --- | --- | --- |
| **Super Admin** | `super@forensics.local` | `super123` | Everything, incl. changing other Super Admins |
| **Admin** | `admin@forensics.local` | `admin123` | Admin panel, roles, audit log, system config, custody corrections |
| **Lead Investigator** | `lead@student.uol.edu.pk` | `student123` | Cases, assignment, status workflow, deletes |
| **Investigator** | `ayesha@student.uol.edu.pk` | `student123` | Cases, evidence, custody, analysis requests |
| **Investigator** | `bilal@student.uol.edu.pk` | `student123` | Same as above |
| **Investigator** | `danish@student.uol.edu.pk` | `student123` | Same as above |
| **Forensic Analyst** | `hira@student.uol.edu.pk` | `student123` | Lab queue, analysis results, modules, evidence |
| **Student / Trainee** | `trainee@student.uol.edu.pk` | `student123` | Read-only browsing + case notes |

Every route checks the role on the server — opening a forbidden URL directly
returns 403. Students cannot create or edit records; only leads/admins can
delete cases; only admins can correct or delete custody entries.

## Features

- **Dashboard:** live totals, cases by status/type, evidence by type,
  monthly trend, analyst workload, latest cases, pending analysis, latest
  custody activity — all from the database, rendered as SVG charts
  (no JavaScript chart library, no CDN). Per-role panels: analysts see
  their lab queue, investigators see their cases, admins see recent audit
  activity.
- **Case management:** full CRUD, priority, assignment of investigators
  (with a notification to the assignee), collaboration notes, and a
  **status workflow with enforced rules** (`open → under-investigation →
  analysis → awaiting-court → closed`; reopen only by lead/admin).
  Every status change is recorded in a status history.
- **Evidence acquisition & preservation:** acquisition method, device and
  write-blocker note recorded per item, plus storage location.
- **Hashing & integrity:** SHA-256 **and** MD5 on every item. “Verify
  hashes now” recomputes both from the attached source file when one
  exists, otherwise recomputes the recorded-hash fingerprint, and records
  match/mismatch. The **Integrity Checks** page lists the latest result
  for every item.
- **Chain of custody + audit log:** every handover (handler, action,
  purpose, timestamp) plus an app-wide audit log (logins, role changes,
  deletions, edits) with a filterable viewer page.
- **Forensics modules:** disk, memory, mobile and network examination
  records, each linked to a case and evidence.
- **File metadata & EXIF:** upload a file (whitelist: png/jpg/jpeg/gif/
  pdf/txt/log/csv/eml/pcap/zip/docx, 16 MB max, safe filenames, stored in
  `uploads/` outside the web root) and see real extracted metadata — size,
  type, dimensions, SHA-256/MD5 and EXIF fields when present (Pillow).
- **Browser history & log analysis:** timestamped log entries per case
  (source, event, details), searchable and filterable by source.
- **Timeline reconstruction:** one chronological timeline per case
  combining custody events, analysis, status changes, log entries and
  notes.
- **Evidence correlation:** link items to each other with a relation type
  (same-device, same-suspect, derived-from, related-incident, same-source)
  — linked items show on each evidence page.
- **Reports & export:** one-click **PDF investigation report** (case
  summary, evidence list, custody trail, findings) and **CSV/JSON export**
  of a case's evidence.
- **People:** suspect / victim / investigator / witness profiles linked to
  cases with a role in the case.
- **Forensic lab:** stations/benches and equipment with status, and
  booking a station for a case (station is marked occupied, released on
  cancellation).
- **Analytics:** cases over time, evidence by type, case turnaround (avg
  days to close) and analysis turnaround by type — server-rendered SVG.
- **Search, filters, sorting, pagination:** global search across cases,
  evidence and people; every list table has filters, sorting and
  pagination.
- **Notifications & activity feed:** assignments and completed analyses
  create real notifications (bell in the top bar, unread count).
- **Profile & system config:** change display name, password and theme;
  admins configure lab name, retention, upload limit and announcements.
- **Security:** per-session CSRF token validated on every POST, werkzeug
  password hashing, parameterised queries only, hardened sessions
  (8-hour permanent lifetime, HttpOnly, SameSite=Lax), input validation
  and sanitisation, custom 403/404/500 pages.

## Admin setup — secret key

The Flask `SECRET_KEY` is read from the `FORENSICS_SECRET_KEY` environment
variable. If it is not set, the app generates a random key on first start
and persists it in `.secret_key` (mode 0600) next to `app.py` — never commit
that file. To rotate the key, stop the service, delete `.secret_key` (all
sessions are invalidated) and restart. The same setup is documented on the
System Config page (`/config`, admins only).

## Run locally

```bash
cd digital-forensics
python3 -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install flask fpdf2 pillow
python3 seed.py                   # creates forensics.db + demo data
python3 migrate.py                # idempotent: adds roles, lab, people,
                                  # modules, log entries (safe to re-run)
python3 app.py
```

Open **http://localhost:5007**

To start fresh, delete `forensics.db` and run `python3 seed.py` + `python3 migrate.py`.

## Deploy / update on AWS EC2 (Ubuntu)

The app runs as the `digital-forensics` systemd service (gunicorn) on
`http://3.26.226.123:5007`. To deploy an update:

```bash
# from this folder, via the egress proxy (see project notes for the tunnel)
scp -r app.py schema.sql seed.py migrate.py README.md QA-CHECKLIST.md \
  static templates ubuntu@3.26.226.123:/home/ubuntu/digital-forensics/
ssh ubuntu@3.26.226.123
cd /home/ubuntu/digital-forensics
source venv/bin/activate
pip install fpdf2 pillow        # once
python3 migrate.py              # upgrades the LIVE db in place — never
                                # replace forensics.db or re-run seed.py
sudo systemctl restart digital-forensics
curl -s -o /dev/null -w '%{http_code}\n' http://localhost:5007/
```

Seeded demo data: 7 cases — phishing email investigation, ransomware
incident, insider data theft, seized mobile device (exam cheating ring),
financial fraud (awaiting court), unauthorised server access, and one closed
case (USB drive found in the parking lot) — with 19 evidence items, a 34-entry
chain-of-custody log and 9 lab analysis requests (3 completed with written
results, 3 in progress, 3 pending).

## 2-minute class demo script

> "This is FORENSIX, a digital forensics lab system. In real investigations
> the evidence is only as good as its chain of custody — if you cannot prove
> who held a hard drive at every moment, the court throws it out. This system
> tracks exactly that."
>
> 1. **Dashboard (15s):** "Seven cases, nineteen evidence items, thirty-four
> custody entries — live charts, no fake numbers. The ransomware case is in
> analysis; three lab requests are waiting."
> 2. **Case workflow (25s):** open the ransomware case. "Disk image, memory
> dump, the ransom note — each with SHA-256 and MD5. I move it from analysis
> to awaiting-court — the workflow only allows the next legal step — and
> assign it to Ayesha, who gets a notification."
> 3. **Integrity (20s):** open the seized phone. "I click Verify hashes —
> it recomputes SHA-256 and MD5 and records match. The Integrity page shows
> the latest check for every item."
> 4. **Timeline + PDF (25s):** "One timeline: custody, analysis, status
> changes and logs in order. And the PDF report — real case data, evidence
> list, custody trail, findings — ready for court."
> 5. **Roles (25s):** log in as the trainee. "Same site, but New Case is
> gone — and opening /admin directly gives a 403. Roles are enforced on the
> server, not just hidden in the menu." Log in as admin: "The audit log
> shows every login, role change and deletion."

## Run with Docker

```bash
# Build the offline wheelhouse first (the Dockerfile installs from it):
python3 -m pip wheel --no-cache-dir -w vendor -r requirements.txt
docker build -t digital-forensics:latest .
docker run -d --name forensics -p 5007:5007 digital-forensics:latest
```

**First run — seed the database (required).** The app creates its SQLite
tables in `init_db()`, which only runs under `python3 app.py` — **not**
under gunicorn. A fresh container therefore has no `forensics.db` until
you create it once (the image deliberately ships without a database
file). Seed the demo data inside the running container:

```bash
docker exec forensics python3 seed.py   # creates forensics.db + demo data
curl -f http://localhost:5007/          # expect HTTP 200
```

To re-seed from scratch, stop the container, delete `forensics.db` and
run `seed.py` again — or use `migrate.py` to upgrade an existing
database in place without wiping data (same as on the server).

**Persistence.** The database and `uploads/` live inside the container
and are lost when it is removed. For a persistent database, bind-mount a
host file (create the empty file first — Docker would otherwise create
a directory at that path):

```bash
touch forensics.db
docker run -d --name forensics -p 5007:5007 \
  -v "$(pwd)/forensics.db:/app/forensics.db" \
  digital-forensics:latest
docker exec forensics python3 seed.py
```

**Secret key.** Set `-e FORENSICS_SECRET_KEY=<random-string>` for stable
sessions across restarts; otherwise the container generates a key on
first start and stores it in `.secret_key` inside the container.

**Quick demo (throwaway database):** seed and serve in one container —
the demo data is lost when the container stops:

```bash
docker run -d --name forensics -p 5007:5007 digital-forensics:latest \
  sh -c "python3 seed.py && exec gunicorn --bind 0.0.0.0:5007 --workers 1 app:app"
```

**docker-compose note:** no `docker-compose.yml` is shipped yet. The
equivalent service is a one-service compose file with `image:
digital-forensics:latest`, `ports: ["5007:5007"]`, the `forensics.db`
bind-mount above, and `environment: FORENSICS_SECRET_KEY` — plus a
one-off `docker compose run --rm forensics python3 seed.py` before the
first `docker compose up`.

## CI (Jenkins)

`Jenkinsfile` is a declarative pipeline (`agent any`) with these stages:

1. **Checkout** — clones this repo from
   `file:///home/hatch/workspace/projects/digital-forensics`, branch `main`.
2. **Test** — no `qa_test.py` exists, so it byte-compiles `app.py`,
   installs `requirements.txt` into a throwaway venv and runs
   `python3 -c "import app"` (proves every import resolves). Output is
   saved to `test.log`.
3. **Docker Build** — `docker build -t digital-forensics:latest .`
4. **Smoke Test** — starts the image detached on port 5007 (seeding a
   fresh demo database first, because gunicorn never calls `init_db()`),
   retries `curl http://localhost:5007/` for up to 30 s, then asserts
   HTTP 200 with `curl -f`.
5. **Archive** — archives `test.log` as a build artifact.

`post { always }` stops and removes the `forensics-smoke` test container
and deletes the throwaway `.venv-ci`, so no test container is left
running after the build.
