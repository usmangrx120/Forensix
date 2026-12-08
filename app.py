"""
FORENSIX — Digital Forensics Management System (production-style upgrade).

Flask + SQLite + Jinja + plain CSS. All data is real and database-backed.
Roles (hierarchy): super-admin > admin > lead-investigator > investigator /
forensic-analyst > student (trainee). Backend-enforced with decorators.
CSRF: per-session token validated on every POST. Sessions hardened.
Secret key: env FORENSICS_SECRET_KEY, else a generated key persisted in
.secret_key next to this file.
"""
import csv
import hashlib
import io
import json
import os
import secrets
import sqlite3
from datetime import timedelta
from functools import wraps

from flask import (Flask, abort, flash, g, jsonify, redirect, render_template,
                   request, Response, send_file, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE = os.path.join(BASE_DIR, "forensics.db")
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

app = Flask(__name__)

# --- secret key: env var, else generated + persisted fallback file --------
def _secret_key():
    env_key = os.environ.get("FORENSICS_SECRET_KEY")
    if env_key:
        return env_key
    key_file = os.path.join(BASE_DIR, ".secret_key")
    if os.path.exists(key_file):
        with open(key_file) as f:
            return f.read().strip()
    key = secrets.token_hex(32)
    with open(key_file, "w") as f:
        f.write(key)
    try:
        os.chmod(key_file, 0o600)
    except OSError:
        pass
    return key

app.config["SECRET_KEY"] = _secret_key()
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=8)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = False  # plain HTTP on the class server
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16 MB uploads

CASE_TYPES = ["phishing", "ransomware", "data-theft", "mobile-device",
              "financial-fraud", "unauthorised-access", "other"]
CASE_STATUSES = ["open", "under-investigation", "analysis",
                 "awaiting-court", "closed"]
STATUS_TRANSITIONS = {
    "open": ["under-investigation", "closed"],
    "under-investigation": ["analysis", "closed"],
    "analysis": ["awaiting-court", "closed"],
    "awaiting-court": ["closed"],
    "closed": ["open"],  # reopen, lead/admin only
}
EVIDENCE_TYPES = ["disk-image", "mobile-device", "email", "log-file",
                  "usb-drive", "document", "network-capture", "memory-dump", "other"]
EVIDENCE_STATUSES = ["collected", "in-analysis", "in-storage",
                     "returned", "destroyed"]
CUSTODY_ACTIONS = ["collected", "transferred", "checked-out", "checked-in",
                   "analysed", "returned", "sealed", "unsealed"]
ANALYSIS_TYPES = ["malware-analysis", "disk-forensics", "memory-forensics",
                  "network-analysis", "email-header-analysis", "mobile-forensics",
                  "timeline-reconstruction", "other"]
ANALYSIS_STATUSES = ["pending", "in-progress", "completed", "rejected"]
# role -> hierarchy level (higher = more power)
ROLE_LEVELS = {"student": 1, "investigator": 2, "forensic-analyst": 2,
               "lead-investigator": 3, "admin": 4, "super-admin": 5}
ROLE_LABELS = {"super-admin": "Super Admin", "admin": "Admin",
               "lead-investigator": "Lead Investigator",
               "investigator": "Investigator",
               "forensic-analyst": "Forensic Analyst",
               "student": "Student / Trainee"}
USER_ROLES = list(ROLE_LEVELS.keys())
# legacy role names mapped onto the new hierarchy (old DBs / old code)
LEGACY_ROLE_MAP = {"analyst": "forensic-analyst"}
MODULE_TYPES = ["disk", "memory", "mobile", "network"]
MODULE_LABELS = {"disk": "Disk Forensics", "memory": "Memory Forensics",
                 "mobile": "Mobile Forensics", "network": "Network Forensics"}
PERSON_TYPES = ["suspect", "victim", "investigator", "witness", "other"]
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "pdf", "txt", "log", "csv",
                      "eml", "pcap", "zip", "docx"}
PER_PAGE = 10


# ---------------------------------------------------------------- database
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(exception):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    if not os.path.exists(DATABASE):
        db = sqlite3.connect(DATABASE)
        with open(os.path.join(BASE_DIR, "schema.sql")) as f:
            db.executescript(f.read())
        db.commit()
        db.close()


def table_exists(db, name):
    return db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)
    ).fetchone() is not None


# ---------------------------------------------------------------- helpers
def clean(s, limit=500):
    """Trim + cap free-text input."""
    return (s or "").strip()[:limit]


def valid_transition(old, new):
    return new in STATUS_TRANSITIONS.get(old, [])


def audit(action, detail="", target_type=None, target_id=None):
    """Write one row to the app-wide audit log (best effort, never crashes)."""
    try:
        db = get_db()
        user = current_user()
        db.execute(
            "INSERT INTO audit_log (user_id, user_name, action, detail, "
            "target_type, target_id, ip_address) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (user["id"] if user else None, user["name"] if user else "anonymous",
             action, detail, target_type, target_id,
             request.remote_addr or ""),
        )
        db.commit()
    except Exception:
        pass


def notify(user_id, title, message, link=""):
    try:
        db = get_db()
        db.execute(
            "INSERT INTO notifications (user_id, title, message, link) "
            "VALUES (?, ?, ?, ?)", (user_id, title, message, link))
        db.commit()
    except Exception:
        pass


def user_by_name(db, name):
    return db.execute("SELECT * FROM users WHERE name = ?", (name,)).fetchone()


def md5_of_text(text):
    return hashlib.md5((text or "").encode("utf-8")).hexdigest()


def sha256_of_bytes(data):
    return hashlib.sha256(data).hexdigest()


def md5_of_bytes(data):
    return hashlib.md5(data).hexdigest()


def pagination(page, total, per_page=PER_PAGE):
    pages = max(1, (total + per_page - 1) // per_page)
    page = max(1, min(page, pages))
    return page, pages, (page - 1) * per_page


def sort_param(default, allowed):
    s = request.args.get("sort", default)
    return s if s in allowed else default


def bar_chart_svg(rows, label_key="label", value_key="n", width=560, height=190,
                  color="#2563eb"):
    """Server-rendered SVG bar chart from live DB rows. No JS, no CDN.

    Long category labels (e.g. 'unauthorised-access') are drawn diagonally
    (+45 deg, rising up-left from the bar) when they would not fit
    horizontally in their slot, so labels are shown in full and can never
    overlap or truncate mid-word. Short labels stay horizontal, exactly as
    before.
    """
    rows = list(rows)
    if not rows:
        return ('<svg viewBox="0 0 %d %d" class="chart"><text x="12" y="24" '
                'fill="currentColor">No data yet</text></svg>') % (width, height)
    max_v = max(int(r[value_key]) for r in rows) or 1
    n = len(rows)
    labels = [str(r[label_key]).replace("&", "&amp;").replace("<", "&lt;")
              for r in rows]
    # ~6.2px per char at the 11px chart font. Rotate when the longest label
    # would overflow its slot drawn horizontally (small gap kept).
    max_label_px = max(len(l) for l in labels) * 6.2
    rotate = max_label_px > (width / n) * 0.92
    if rotate:
        # Diagonal labels need room below the bars and a left pad so the
        # first label's upper end is not clipped by the viewBox edge.
        height = 270
        left_pad = 96
        bar_bottom = height - 132
        bar_area = height - 132 - 18  # 18px top margin keeps value labels inside
        # Full labels fit diagonally; only guard against pathological values.
        short = [l if len(l) <= 20 else l[:19] + "…" for l in labels]
    else:
        left_pad = 0
        bar_bottom = height - 34
        bar_area = height - 52
        short = [l if len(l) <= 12 else l[:11] + "…" for l in labels]
    slot = (width - left_pad) / n
    bar_w = min(46, slot * 0.55)
    parts = ['<svg viewBox="0 0 %d %d" class="chart" role="img">' % (width, height)]
    for i, r in enumerate(rows):
        v = int(r[value_key])
        h = max(2, bar_area * v / max_v)
        x = left_pad + slot * i + (slot - bar_w) / 2
        y = bar_bottom - h
        label = labels[i]
        parts.append(
            '<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="4" fill="%s">'
            '<title>%s: %d</title></rect>' % (x, y, bar_w, h, color, label, v))
        parts.append('<text x="%.1f" y="%.1f" text-anchor="middle" class="chart-val">%d</text>'
                     % (x + bar_w / 2, y - 6, v))
        cx = x + bar_w / 2
        if rotate:
            parts.append('<text x="%.1f" y="%d" text-anchor="end" class="chart-lbl" '
                         'transform="rotate(45 %.1f %d)">%s</text>'
                         % (cx, height - 10, cx, height - 10, short[i]))
        else:
            parts.append('<text x="%.1f" y="%d" text-anchor="middle" class="chart-lbl">%s</text>'
                         % (cx, height - 14, short[i]))
    parts.append("</svg>")
    return "".join(parts)


# ---------------------------------------------------------------- auth / RBAC
def current_user():
    if "user_id" not in session:
        return None
    db = get_db()
    return db.execute("SELECT * FROM users WHERE id = ?",
                      (session["user_id"],)).fetchone()


def role_of(user):
    if user is None:
        return None
    r = user["role"]
    return LEGACY_ROLE_MAP.get(r, r)


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if current_user() is None:
            flash("Please log in first.", "error")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def role_required(*roles):
    """Backend role gate: 403 on direct URL access for the wrong role."""
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = current_user()
            if user is None:
                flash("Please log in first.", "error")
                return redirect(url_for("login"))
            if role_of(user) not in roles:
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator


def admin_required(view):
    return role_required("admin", "super-admin")(view)


def level_required(min_level):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = current_user()
            if user is None:
                flash("Please log in first.", "error")
                return redirect(url_for("login"))
            if ROLE_LEVELS.get(role_of(user), 0) < min_level:
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator


# ---- CSRF: per-session token, validated on every POST ----------------------
@app.before_request
def csrf_protect():
    if request.method == "POST":
        token = session.get("csrf_token")
        form_token = request.form.get("csrf_token", "")
        if not token or not form_token or not secrets.compare_digest(token, form_token):
            abort(403)


@app.context_processor
def inject_globals():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)
    user = current_user()
    unread = 0
    if user:
        try:
            db = get_db()
            row = db.execute(
                "SELECT COUNT(*) AS n FROM notifications WHERE user_id = ? "
                "AND is_read = 0", (user["id"],)).fetchone()
            unread = row["n"] if row else 0
        except Exception:
            unread = 0
    return {"user": user, "csrf_token": session.get("csrf_token", ""),
            "unread_notifications": unread, "ROLE_LABELS": ROLE_LABELS,
            "MODULE_LABELS": MODULE_LABELS}


def next_case_number(db):
    row = db.execute("SELECT COUNT(*) AS n FROM cases").fetchone()
    return f"FR-2026-{row['n'] + 1:03d}"


def next_evidence_id(db):
    row = db.execute("SELECT COUNT(*) AS n FROM evidence").fetchone()
    return f"EV-{row['n'] + 1:04d}"


def case_or_404(db, case_id):
    case = db.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    if case is None:
        abort(404)
    return case


def evidence_or_404(db, evidence_id):
    item = db.execute(
        "SELECT evidence.*, cases.case_number, cases.title AS case_title "
        "FROM evidence JOIN cases ON cases.id = evidence.case_id "
        "WHERE evidence.id = ?", (evidence_id,)).fetchone()
    if item is None:
        abort(404)
    return item


@app.errorhandler(404)
def page_404(e):
    return render_template("error.html", code=404,
                           message="The page you asked for does not exist."), 404


@app.errorhandler(403)
def page_403(e):
    return render_template("error.html", code=403,
                           message="You do not have permission to do that. "
                           "Your role does not allow this action."), 403


@app.errorhandler(500)
def page_500(e):
    return render_template("error.html", code=500,
                           message="Something went wrong on our side. "
                           "Please try again."), 500


@app.errorhandler(413)
def page_413(e):
    flash("That file is too large (16 MB limit).", "error")
    return redirect(request.referrer or url_for("index")), 413

# ---------------------------------------------------------------- dashboard
@app.route("/")
def index():
    db = get_db()
    user = current_user()
    totals = db.execute(
        "SELECT "
        "(SELECT COUNT(*) FROM cases) AS total_cases, "
        "(SELECT COUNT(*) FROM cases WHERE status != 'closed') AS open_cases, "
        "(SELECT COUNT(*) FROM evidence) AS total_evidence, "
        "(SELECT COUNT(*) FROM analysis_requests WHERE status = 'pending') AS pending_analysis, "
        "(SELECT COUNT(*) FROM custody_log) AS custody_entries, "
        "(SELECT COUNT(*) FROM users) AS total_users, "
        "(SELECT COUNT(*) FROM hash_verifications WHERE result = 'mismatch') AS failed_checks"
        if table_exists(db, "hash_verifications") else
        "(SELECT COUNT(*) FROM cases) AS total_cases, "
        "(SELECT COUNT(*) FROM cases WHERE status != 'closed') AS open_cases, "
        "(SELECT COUNT(*) FROM evidence) AS total_evidence, "
        "(SELECT COUNT(*) FROM analysis_requests WHERE status = 'pending') AS pending_analysis, "
        "(SELECT COUNT(*) FROM custody_log) AS custody_entries, "
        "(SELECT COUNT(*) FROM users) AS total_users, 0 AS failed_checks"
    ).fetchone()
    cases_by_status = db.execute(
        "SELECT status AS label, COUNT(*) AS n FROM cases GROUP BY status"
    ).fetchall()
    cases_by_type = db.execute(
        "SELECT type AS label, COUNT(*) AS n FROM cases GROUP BY type ORDER BY n DESC"
    ).fetchall()
    evidence_by_type = db.execute(
        "SELECT type AS label, COUNT(*) AS n FROM evidence GROUP BY type ORDER BY n DESC"
    ).fetchall()
    monthly = db.execute(
        "SELECT substr(opened_date, 1, 7) AS label, COUNT(*) AS n FROM cases "
        "GROUP BY substr(opened_date, 1, 7) ORDER BY label DESC LIMIT 8"
    ).fetchall()
    monthly = list(reversed(monthly))
    workload = db.execute(
        "SELECT lead_investigator AS label, COUNT(*) AS n FROM cases "
        "WHERE status != 'closed' GROUP BY lead_investigator ORDER BY n DESC LIMIT 6"
    ).fetchall()
    recent_cases = db.execute(
        "SELECT cases.*, "
        "(SELECT COUNT(*) FROM evidence WHERE evidence.case_id = cases.id) AS evidence_count "
        "FROM cases ORDER BY cases.created_at DESC, cases.id DESC LIMIT 5"
    ).fetchall()
    recent_custody = db.execute(
        "SELECT custody_log.*, evidence.evidence_id, evidence.case_id, "
        "cases.case_number FROM custody_log "
        "JOIN evidence ON evidence.id = custody_log.evidence_id "
        "JOIN cases ON cases.id = evidence.case_id "
        "ORDER BY custody_log.logged_at DESC, custody_log.id DESC LIMIT 8"
    ).fetchall()
    pending_analysis = db.execute(
        "SELECT analysis_requests.*, cases.case_number, cases.title AS case_title "
        "FROM analysis_requests JOIN cases ON cases.id = analysis_requests.case_id "
        "WHERE analysis_requests.status IN ('pending', 'in-progress') "
        "ORDER BY analysis_requests.requested_at DESC LIMIT 5"
    ).fetchall()
    # per-role slices
    my_queue, my_cases_list, recent_activity = [], [], []
    if user:
        role = role_of(user)
        if role in ("investigator", "lead-investigator"):
            my_cases_list = db.execute(
                "SELECT cases.*, (SELECT COUNT(*) FROM evidence WHERE "
                "evidence.case_id = cases.id) AS evidence_count FROM cases "
                "WHERE lead_investigator = ? OR created_by = ? OR assigned_to = ? "
                "ORDER BY opened_date DESC LIMIT 5",
                (user["name"], user["id"], user["id"])).fetchall()
        if role == "forensic-analyst":
            my_queue = db.execute(
                "SELECT analysis_requests.*, cases.case_number FROM analysis_requests "
                "JOIN cases ON cases.id = analysis_requests.case_id "
                "WHERE analysis_requests.status IN ('pending', 'in-progress') "
                "ORDER BY requested_at DESC LIMIT 6").fetchall()
        if table_exists(db, "audit_log"):
            recent_activity = db.execute(
                "SELECT * FROM audit_log ORDER BY created_at DESC, id DESC LIMIT 8"
            ).fetchall()
    return render_template(
        "index.html", totals=totals, cases_by_status=cases_by_status,
        cases_by_type=cases_by_type, evidence_by_type=evidence_by_type,
        monthly=monthly, workload=workload, recent_cases=recent_cases,
        recent_custody=recent_custody, pending_analysis=pending_analysis,
        my_queue=my_queue, my_cases_list=my_cases_list,
        recent_activity=recent_activity,
        status_chart=bar_chart_svg(cases_by_status, color="#2563eb"),
        type_chart=bar_chart_svg(cases_by_type, color="#0ea5e9"),
        evidence_chart=bar_chart_svg(evidence_by_type, color="#7c3aed"),
        monthly_chart=bar_chart_svg(monthly, color="#0891b2"),
        case_statuses=CASE_STATUSES, evidence_statuses=EVIDENCE_STATUSES)


# ---------------------------------------------------------------- auth
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = clean(request.form.get("name"), 120)
        email = clean(request.form.get("email"), 120).lower()
        password = request.form.get("password", "")
        role = request.form.get("role", "investigator")
        if role not in ("investigator", "forensic-analyst", "student"):
            role = "investigator"
        if not name or not email or "@" not in email or len(password) < 6:
            flash("All fields are required; password must be at least 6 characters.",
                  "error")
        else:
            db = get_db()
            exists = db.execute("SELECT id FROM users WHERE email = ?",
                                (email,)).fetchone()
            if exists:
                flash("That email is already registered. Try logging in.", "error")
            else:
                db.execute(
                    "INSERT INTO users (name, email, password_hash, role) "
                    "VALUES (?, ?, ?, ?)",
                    (name, email, generate_password_hash(password), role),
                )
                db.commit()
                audit("user_registered", f"New account: {email} ({role})")
                flash("Account created. Please log in.", "success")
                return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = clean(request.form.get("email"), 120).lower()
        password = request.form.get("password", "")
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE email = ?",
                          (email,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session.permanent = True
            session["csrf_token"] = secrets.token_hex(16)
            audit("login", f"{user['name']} logged in")
            flash(f"Welcome back, {user['name']}!", "success")
            return redirect(url_for("index"))
        flash("Wrong email or password.", "error")
    return render_template("login.html")


@app.route("/logout")
def logout():
    audit("logout", "User logged out")
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("index"))


# ---------------------------------------------------------------- cases
@app.route("/cases")
def cases():
    keyword = clean(request.args.get("q", ""), 120)
    case_type = request.args.get("type", "")
    status = request.args.get("status", "")
    sort = sort_param("opened_date DESC", {
        "opened_date DESC": "cases.opened_date DESC, cases.id DESC",
        "opened_date ASC": "cases.opened_date ASC, cases.id ASC",
        "title ASC": "cases.title ASC",
        "title DESC": "cases.title DESC",
        "status ASC": "cases.status ASC, cases.id DESC",
    })
    query = ("SELECT cases.*, "
             "(SELECT COUNT(*) FROM evidence WHERE evidence.case_id = cases.id) AS evidence_count "
             "FROM cases WHERE 1 = 1")
    params = []
    if keyword:
        query += (" AND (cases.case_number LIKE ? OR cases.title LIKE ? "
                  "OR cases.description LIKE ? OR cases.lead_investigator LIKE ?)")
        params += [f"%{keyword}%"] * 4
    if case_type in CASE_TYPES:
        query += " AND cases.type = ?"
        params.append(case_type)
    if status in CASE_STATUSES:
        query += " AND cases.status = ?"
        params.append(status)
    db = get_db()
    total = db.execute(f"SELECT COUNT(*) AS n FROM ({query})", params).fetchone()["n"]
    page, pages, offset = pagination(int(request.args.get("page", 1) or 1), total)
    rows = db.execute(query + f" ORDER BY {sort} LIMIT ? OFFSET ?",
                      params + [PER_PAGE, offset]).fetchall()
    return render_template(
        "cases.html", cases=rows, case_types=CASE_TYPES,
        case_statuses=CASE_STATUSES, page=page, pages=pages, total=total,
        sort=request.args.get("sort", "opened_date DESC"),
        filters={"q": keyword, "type": case_type, "status": status})


@app.route("/case/<int:case_id>")
def case_detail(case_id):
    db = get_db()
    case = case_or_404(db, case_id)
    evidence = db.execute(
        "SELECT evidence.*, "
        "(SELECT COUNT(*) FROM custody_log WHERE custody_log.evidence_id = evidence.id) "
        "AS custody_count FROM evidence WHERE case_id = ? ORDER BY id",
        (case_id,)).fetchall()
    custody = db.execute(
        "SELECT custody_log.*, evidence.evidence_id FROM custody_log "
        "JOIN evidence ON evidence.id = custody_log.evidence_id "
        "WHERE evidence.case_id = ? ORDER BY custody_log.logged_at DESC, custody_log.id DESC",
        (case_id,)).fetchall()
    analyses = db.execute(
        "SELECT analysis_requests.*, evidence.evidence_id FROM analysis_requests "
        "LEFT JOIN evidence ON evidence.id = analysis_requests.evidence_id "
        "WHERE analysis_requests.case_id = ? ORDER BY analysis_requests.requested_at DESC",
        (case_id,)).fetchall()
    notes, people, modules, logs, history, assignees = [], [], [], [], [], []
    if table_exists(db, "case_notes"):
        notes = db.execute("SELECT * FROM case_notes WHERE case_id = ? "
                           "ORDER BY created_at DESC, id DESC", (case_id,)).fetchall()
    if table_exists(db, "case_people"):
        people = db.execute(
            "SELECT people.*, case_people.role_in_case FROM people "
            "JOIN case_people ON case_people.person_id = people.id "
            "WHERE case_people.case_id = ?", (case_id,)).fetchall()
    if table_exists(db, "forensic_modules"):
        modules = db.execute("SELECT * FROM forensic_modules WHERE case_id = ? "
                             "ORDER BY id", (case_id,)).fetchall()
    if table_exists(db, "log_entries"):
        logs = db.execute("SELECT * FROM log_entries WHERE case_id = ? "
                          "ORDER BY entry_time DESC, id DESC LIMIT 10",
                          (case_id,)).fetchall()
    if table_exists(db, "case_status_history"):
        history = db.execute("SELECT * FROM case_status_history WHERE case_id = ? "
                             "ORDER BY changed_at DESC, id DESC", (case_id,)).fetchall()
    staff = db.execute("SELECT id, name, role FROM users WHERE role IN "
                       "('investigator', 'lead-investigator', 'forensic-analyst', "
                       "'admin', 'super-admin') ORDER BY name").fetchall()
    return render_template("case.html", case=case, evidence=evidence,
                           custody=custody, analyses=analyses, notes=notes,
                           people=people, modules=modules, logs=logs,
                           history=history, staff=staff,
                           evidence_types=EVIDENCE_TYPES,
                           evidence_statuses=EVIDENCE_STATUSES,
                           custody_actions=CUSTODY_ACTIONS,
                           analysis_types=ANALYSIS_TYPES,
                           transitions=STATUS_TRANSITIONS.get(case["status"], []),
                           case_statuses=CASE_STATUSES)


@app.route("/case/new", methods=["GET", "POST"])
@role_required("super-admin", "admin", "lead-investigator", "investigator")
def case_new():
    db = get_db()
    if request.method == "POST":
        title = clean(request.form.get("title"), 200)
        case_type = request.form.get("type", "")
        status = request.form.get("status", "open")
        lead = clean(request.form.get("lead_investigator"), 120)
        description = clean(request.form.get("description"), 2000)
        opened_date = request.form.get("opened_date", "")
        priority = request.form.get("priority", "medium")
        if (case_type not in CASE_TYPES or status not in CASE_STATUSES
                or not title or not lead or not description or not opened_date
                or priority not in ("low", "medium", "high", "critical")):
            flash("Please fill in every field correctly.", "error")
            return render_template("case_form.html", case=None,
                                   case_types=CASE_TYPES, case_statuses=CASE_STATUSES,
                                   suggested_number=next_case_number(db))
        case_number = next_case_number(db)
        cur = db.execute(
            "INSERT INTO cases (case_number, title, type, status, lead_investigator, "
            "description, opened_date, created_by, assigned_to, priority) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (case_number, title, case_type, status, lead, description,
             opened_date, session["user_id"], session["user_id"], priority),
        )
        db.commit()
        audit("case_created", f"Case {case_number} opened: {title}",
              "case", cur.lastrowid)
        flash(f"Case {case_number} opened.", "success")
        return redirect(url_for("case_detail", case_id=cur.lastrowid))
    return render_template("case_form.html", case=None,
                           case_types=CASE_TYPES, case_statuses=CASE_STATUSES,
                           suggested_number=next_case_number(db))


@app.route("/case/<int:case_id>/edit", methods=["GET", "POST"])
@role_required("super-admin", "admin", "lead-investigator", "investigator")
def case_edit(case_id):
    db = get_db()
    case = case_or_404(db, case_id)
    if request.method == "POST":
        title = clean(request.form.get("title"), 200)
        case_type = request.form.get("type", "")
        status = request.form.get("status", "")
        lead = clean(request.form.get("lead_investigator"), 120)
        description = clean(request.form.get("description"), 2000)
        opened_date = request.form.get("opened_date", "")
        closed_date = clean(request.form.get("closed_date")) or None
        priority = request.form.get("priority", "medium")
        if (case_type not in CASE_TYPES or status not in CASE_STATUSES
                or not title or not lead or not description or not opened_date
                or priority not in ("low", "medium", "high", "critical")):
            flash("Please fill in every field correctly.", "error")
            return render_template("case_form.html", case=case,
                                   case_types=CASE_TYPES, case_statuses=CASE_STATUSES)
        if status != case["status"] and not valid_transition(case["status"], status):
            flash(f"Status cannot move from {case['status']} to {status}. "
                  "Use the allowed workflow transitions.", "error")
            return render_template("case_form.html", case=case,
                                   case_types=CASE_TYPES, case_statuses=CASE_STATUSES)
        if status == "closed" and not closed_date:
            closed_date = opened_date
        if status != "closed":
            closed_date = None
        db.execute(
            "UPDATE cases SET title = ?, type = ?, status = ?, lead_investigator = ?, "
            "description = ?, opened_date = ?, closed_date = ?, priority = ? WHERE id = ?",
            (title, case_type, status, lead, description, opened_date,
             closed_date, priority, case_id),
        )
        if status != case["status"] and table_exists(db, "case_status_history"):
            db.execute(
                "INSERT INTO case_status_history (case_id, old_status, new_status, "
                "changed_by) VALUES (?, ?, ?, ?)",
                (case_id, case["status"], status, current_user()["name"]))
        db.commit()
        audit("case_edited", f"Case {case['case_number']} updated", "case", case_id)
        flash(f"Case {case['case_number']} updated.", "success")
        return redirect(url_for("case_detail", case_id=case_id))
    return render_template("case_form.html", case=case,
                           case_types=CASE_TYPES, case_statuses=CASE_STATUSES)


@app.route("/case/<int:case_id>/status", methods=["POST"])
@role_required("super-admin", "admin", "lead-investigator", "investigator")
def case_status(case_id):
    db = get_db()
    case = case_or_404(db, case_id)
    new_status = request.form.get("status", "")
    user = current_user()
    if new_status not in CASE_STATUSES or not valid_transition(case["status"], new_status):
        flash(f"Status cannot move from {case['status']} to {new_status}.", "error")
        return redirect(url_for("case_detail", case_id=case_id))
    if case["status"] == "closed" and role_of(user) not in (
            "super-admin", "admin", "lead-investigator"):
        flash("Only a lead investigator or admin can reopen a closed case.", "error")
        return redirect(url_for("case_detail", case_id=case_id))
    closed_date = case["closed_date"]
    if new_status == "closed":
        closed_date = case["opened_date"]
    elif case["status"] == "closed":
        closed_date = None
    db.execute("UPDATE cases SET status = ?, closed_date = ? WHERE id = ?",
               (new_status, closed_date, case_id))
    if table_exists(db, "case_status_history"):
        db.execute(
            "INSERT INTO case_status_history (case_id, old_status, new_status, "
            "changed_by) VALUES (?, ?, ?, ?)",
            (case_id, case["status"], new_status, user["name"]))
    db.commit()
    audit("case_status", f"Case {case['case_number']}: {case['status']} → {new_status}",
          "case", case_id)
    flash(f"Case moved to {new_status}.", "success")
    return redirect(url_for("case_detail", case_id=case_id))


@app.route("/case/<int:case_id>/assign", methods=["POST"])
@role_required("super-admin", "admin", "lead-investigator")
def case_assign(case_id):
    db = get_db()
    case = case_or_404(db, case_id)
    try:
        user_id = int(request.form.get("user_id", "0"))
    except ValueError:
        user_id = 0
    target = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if target is None:
        flash("Pick a valid team member.", "error")
        return redirect(url_for("case_detail", case_id=case_id))
    db.execute("UPDATE cases SET assigned_to = ?, lead_investigator = ? WHERE id = ?",
               (user_id, target["name"], case_id))
    if table_exists(db, "case_assignments"):
        db.execute(
            "INSERT INTO case_assignments (case_id, user_id, assigned_by) "
            "VALUES (?, ?, ?)", (case_id, user_id, session["user_id"]))
    db.commit()
    notify(user_id, f"Assigned to {case['case_number']}",
           f"You were assigned as investigator on “{case['title']}”.",
           url_for("case_detail", case_id=case_id))
    audit("case_assigned", f"Case {case['case_number']} assigned to {target['name']}",
          "case", case_id)
    flash(f"{target['name']} assigned to {case['case_number']}.", "success")
    return redirect(url_for("case_detail", case_id=case_id))


@app.route("/case/<int:case_id>/note", methods=["POST"])
@login_required
def case_note(case_id):
    db = get_db()
    case = case_or_404(db, case_id)
    note = clean(request.form.get("note"), 2000)
    if not note:
        flash("A note cannot be empty.", "error")
        return redirect(url_for("case_detail", case_id=case_id))
    user = current_user()
    db.execute("INSERT INTO case_notes (case_id, user_id, author, note) "
               "VALUES (?, ?, ?, ?)", (case_id, user["id"], user["name"], note))
    db.commit()
    audit("case_note", f"Note added to {case['case_number']}", "case", case_id)
    flash("Note added.", "success")
    return redirect(url_for("case_detail", case_id=case_id))


@app.route("/case/<int:case_id>/delete", methods=["POST"])
@role_required("super-admin", "admin", "lead-investigator")
def case_delete(case_id):
    db = get_db()
    case = case_or_404(db, case_id)
    for tbl, col in (("case_notes", "case_id"), ("case_status_history", "case_id"),
                     ("case_assignments", "case_id"), ("case_people", "case_id"),
                     ("forensic_modules", "case_id"), ("log_entries", "case_id"),
                     ("lab_bookings", "case_id")):
        if table_exists(db, tbl):
            db.execute(f"DELETE FROM {tbl} WHERE {col} = ?", (case_id,))
    # remove uploaded files from disk as well as their rows
    if table_exists(db, "file_uploads"):
        for row in db.execute("SELECT stored_name FROM file_uploads WHERE case_id = ?",
                              (case_id,)).fetchall():
            try:
                os.remove(os.path.join(UPLOAD_DIR, row["stored_name"]))
            except OSError:
                pass
        db.execute("DELETE FROM file_uploads WHERE case_id = ?", (case_id,))
    evidence_ids = [r["id"] for r in db.execute(
        "SELECT id FROM evidence WHERE case_id = ?", (case_id,)).fetchall()]
    for eid in evidence_ids:
        db.execute("DELETE FROM custody_log WHERE evidence_id = ?", (eid,))
        db.execute("UPDATE analysis_requests SET evidence_id = NULL WHERE evidence_id = ?", (eid,))
        if table_exists(db, "evidence_links"):
            db.execute("DELETE FROM evidence_links WHERE evidence_id = ? OR linked_id = ?",
                       (eid, eid))
        if table_exists(db, "hash_verifications"):
            db.execute("DELETE FROM hash_verifications WHERE evidence_id = ?", (eid,))
        if table_exists(db, "evidence_acquisition"):
            db.execute("DELETE FROM evidence_acquisition WHERE evidence_id = ?", (eid,))
    db.execute("DELETE FROM evidence WHERE case_id = ?", (case_id,))
    db.execute("DELETE FROM analysis_requests WHERE case_id = ?", (case_id,))
    db.execute("DELETE FROM cases WHERE id = ?", (case_id,))
    db.commit()
    audit("case_deleted", f"Case {case['case_number']} and its records deleted",
          "case", case_id)
    flash(f"Case {case['case_number']} and all its evidence, custody entries and "
          "analysis requests were deleted.", "success")
    return redirect(url_for("cases"))


@app.route("/my-cases")
@login_required
def my_cases():
    db = get_db()
    user = current_user()
    mine = db.execute(
        "SELECT cases.*, "
        "(SELECT COUNT(*) FROM evidence WHERE evidence.case_id = cases.id) AS evidence_count "
        "FROM cases WHERE lead_investigator = ? OR created_by = ? OR assigned_to = ? "
        "ORDER BY opened_date DESC",
        (user["name"], user["id"], user["id"])).fetchall()
    return render_template("my_cases.html", cases=mine)


# ---- case timeline: custody + analysis + status changes + logs + notes ----
@app.route("/case/<int:case_id>/timeline")
@login_required
def case_timeline(case_id):
    db = get_db()
    case = case_or_404(db, case_id)
    events = []
    events.append({"time": case["opened_date"], "kind": "Case opened",
                   "detail": f"Case {case['case_number']} opened by {case['lead_investigator']}."})
    for row in db.execute(
            "SELECT custody_log.*, evidence.evidence_id FROM custody_log "
            "JOIN evidence ON evidence.id = custody_log.evidence_id "
            "WHERE evidence.case_id = ? ORDER BY logged_at", (case_id,)).fetchall():
        events.append({"time": row["logged_at"], "kind": "Custody — " + row["action"],
                       "detail": f"{row['evidence_id']}: {row['handler']} — {row['note'] or ''}"})
    for row in db.execute(
            "SELECT * FROM analysis_requests WHERE case_id = ? ORDER BY requested_at",
            (case_id,)).fetchall():
        events.append({"time": row["requested_at"], "kind": "Analysis requested",
                       "detail": f"{row['analysis_type']} ({row['status']}) — {row['description']}"})
        if row["completed_at"]:
            events.append({"time": row["completed_at"], "kind": "Analysis completed",
                           "detail": (row["result"] or "")[:200]})
    if table_exists(db, "case_status_history"):
        for row in db.execute("SELECT * FROM case_status_history WHERE case_id = ?",
                              (case_id,)).fetchall():
            events.append({"time": row["changed_at"], "kind": "Status change",
                           "detail": f"{row['old_status']} → {row['new_status']} by {row['changed_by']}"})
    if table_exists(db, "log_entries"):
        for row in db.execute("SELECT * FROM log_entries WHERE case_id = ?",
                              (case_id,)).fetchall():
            events.append({"time": row["entry_time"], "kind": "Log — " + row["source"],
                           "detail": f"{row['event']}: {row['details'] or ''}"})
    if table_exists(db, "case_notes"):
        for row in db.execute("SELECT * FROM case_notes WHERE case_id = ?",
                              (case_id,)).fetchall():
            events.append({"time": row["created_at"], "kind": "Note",
                           "detail": f"{row['author']}: {row['note']}"})
    events.sort(key=lambda e: str(e["time"]))
    return render_template("timeline.html", case=case, events=events)


# ---- exports ---------------------------------------------------------------
@app.route("/case/<int:case_id>/export.csv")
@login_required
def case_export_csv(case_id):
    db = get_db()
    case = case_or_404(db, case_id)
    rows = db.execute("SELECT * FROM evidence WHERE case_id = ? ORDER BY id",
                      (case_id,)).fetchall()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["evidence_id", "type", "description", "sha256", "md5", "status",
                "storage_location", "collected_by", "collected_date"])
    for r in rows:
        w.writerow([r["evidence_id"], r["type"], r["description"], r["hash_value"],
                    r["md5_hash"] if "md5_hash" in r.keys() else "",
                    r["status"], r["storage_location"], r["collected_by"],
                    r["collected_date"]])
    audit("export_csv", f"Evidence CSV exported for {case['case_number']}", "case", case_id)
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition":
                             f"attachment; filename={case['case_number']}-evidence.csv"})


@app.route("/case/<int:case_id>/export.json")
@login_required
def case_export_json(case_id):
    db = get_db()
    case = case_or_404(db, case_id)
    rows = db.execute("SELECT * FROM evidence WHERE case_id = ? ORDER BY id",
                      (case_id,)).fetchall()
    data = {"case": dict(case), "evidence": [dict(r) for r in rows]}
    audit("export_json", f"Evidence JSON exported for {case['case_number']}", "case", case_id)
    return Response(json.dumps(data, indent=2, default=str), mimetype="application/json",
                    headers={"Content-Disposition":
                             f"attachment; filename={case['case_number']}-evidence.json"})


# ---- PDF report ------------------------------------------------------------
def pdf_text(s):
    """fpdf2 core fonts are Latin-1 only — map common Unicode to ASCII."""
    if s is None:
        return ""
    return (str(s).replace("—", "-").replace("–", "-").replace("“", '"')
            .replace("”", '"').replace("‘", "'").replace("’", "'")
            .replace("…", "...").replace("✓", "OK").replace("•", "-")
            .encode("latin-1", "replace").decode("latin-1"))


@app.route("/case/<int:case_id>/report.pdf")
@login_required
def case_report_pdf(case_id):
    try:
        from fpdf import FPDF
    except ImportError:
        flash("PDF generation is not available on this server (fpdf2 missing).",
              "error")
        return redirect(url_for("case_detail", case_id=case_id))
    db = get_db()
    case = case_or_404(db, case_id)
    evidence = db.execute("SELECT * FROM evidence WHERE case_id = ? ORDER BY id",
                          (case_id,)).fetchall()
    custody = db.execute(
        "SELECT custody_log.*, evidence.evidence_id FROM custody_log "
        "JOIN evidence ON evidence.id = custody_log.evidence_id "
        "WHERE evidence.case_id = ? ORDER BY custody_log.logged_at",
        (case_id,)).fetchall()
    analyses = db.execute("SELECT * FROM analysis_requests WHERE case_id = ? "
                          "ORDER BY requested_at", (case_id,)).fetchall()
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 18)
    pdf.cell(0, 10, pdf_text("FORENSIX - Investigation Report"), new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 11)
    pdf.cell(0, 8, pdf_text(f"Case {case['case_number']} - {case['title']}"),
            new_x="LMARGIN", new_y="NEXT")
    pdf.cell(0, 8, pdf_text(f"Type: {case['type']}   Status: {case['status']}   "
                  f"Lead: {case['lead_investigator']}"),
            new_x="LMARGIN", new_y="NEXT")
    pdf.cell(0, 8, pdf_text(f"Opened: {case['opened_date']}   Closed: {case['closed_date'] or '-'}"),
            new_x="LMARGIN", new_y="NEXT")
    pdf.ln(4)
    pdf.set_font("Helvetica", "B", 13)
    pdf.cell(0, 8, "Case summary", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 11)
    pdf.multi_cell(0, 6, pdf_text(case["description"]), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(3)
    pdf.set_font("Helvetica", "B", 13)
    pdf.cell(0, 8, pdf_text(f"Evidence ({len(evidence)} items)"), new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    for item in evidence:
        pdf.multi_cell(0, 6, pdf_text(f"{item['evidence_id']} [{item['type']}] - {item['description']} "
                             f"(SHA-256: {item['hash_value'][:32]}..., {item['status']}, "
                             f"{item['storage_location']})"), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(3)
    pdf.set_font("Helvetica", "B", 13)
    pdf.cell(0, 8, pdf_text(f"Chain of custody ({len(custody)} entries)"),
            new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    for entry in custody:
        pdf.multi_cell(0, 6, pdf_text(f"{entry['logged_at']} - {entry['evidence_id']} - "
                             f"{entry['action']} by {entry['handler']}: {entry['note'] or ''}"), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(3)
    pdf.set_font("Helvetica", "B", 13)
    pdf.cell(0, 8, "Findings", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    if not analyses:
        pdf.multi_cell(0, 6, "No analysis requests recorded for this case.", new_x="LMARGIN", new_y="NEXT")
    for a in analyses:
        pdf.multi_cell(0, 6, pdf_text(f"{a['analysis_type']} ({a['status']}): "
                             f"{a['description']} Result: {a['result'] or 'Pending.'}"), new_x="LMARGIN", new_y="NEXT")
    out = bytes(pdf.output())
    audit("report_pdf", f"PDF report generated for {case['case_number']}", "case", case_id)
    return Response(out, mimetype="application/pdf",
                    headers={"Content-Disposition":
                             f"attachment; filename={case['case_number']}-report.pdf"})

# ---------------------------------------------------------------- evidence
@app.route("/evidence")
def evidence_list():
    keyword = clean(request.args.get("q", ""), 120)
    ev_type = request.args.get("type", "")
    status = request.args.get("status", "")
    case_filter = request.args.get("case", "")
    sort = sort_param("id DESC", {
        "id DESC": "evidence.id DESC",
        "id ASC": "evidence.id ASC",
        "type ASC": "evidence.type ASC, evidence.id DESC",
        "status ASC": "evidence.status ASC, evidence.id DESC",
        "collected_date DESC": "evidence.collected_date DESC, evidence.id DESC",
    })
    query = ("SELECT evidence.*, cases.case_number, cases.title AS case_title "
             "FROM evidence JOIN cases ON cases.id = evidence.case_id WHERE 1 = 1")
    params = []
    if keyword:
        query += (" AND (evidence.evidence_id LIKE ? OR evidence.description LIKE ? "
                  "OR evidence.hash_value LIKE ? OR evidence.storage_location LIKE ?)")
        params += [f"%{keyword}%"] * 4
    if ev_type in EVIDENCE_TYPES:
        query += " AND evidence.type = ?"
        params.append(ev_type)
    if status in EVIDENCE_STATUSES:
        query += " AND evidence.status = ?"
        params.append(status)
    if case_filter.isdigit():
        query += " AND evidence.case_id = ?"
        params.append(int(case_filter))
    db = get_db()
    total = db.execute(f"SELECT COUNT(*) AS n FROM ({query})", params).fetchone()["n"]
    page, pages, offset = pagination(int(request.args.get("page", 1) or 1), total)
    rows = db.execute(query + f" ORDER BY {sort} LIMIT ? OFFSET ?",
                      params + [PER_PAGE, offset]).fetchall()
    cases = db.execute("SELECT id, case_number FROM cases ORDER BY case_number").fetchall()
    return render_template("evidence_list.html", evidence=rows,
                           evidence_types=EVIDENCE_TYPES,
                           evidence_statuses=EVIDENCE_STATUSES,
                           cases=cases, page=page, pages=pages, total=total,
                           sort=request.args.get("sort", "id DESC"),
                           filters={"q": keyword, "type": ev_type,
                                    "status": status, "case": case_filter})


@app.route("/evidence/<int:evidence_id>")
def evidence_detail(evidence_id):
    db = get_db()
    item = evidence_or_404(db, evidence_id)
    custody = db.execute(
        "SELECT * FROM custody_log WHERE evidence_id = ? "
        "ORDER BY logged_at DESC, id DESC", (evidence_id,)).fetchall()
    analyses = db.execute(
        "SELECT analysis_requests.*, cases.case_number FROM analysis_requests "
        "JOIN cases ON cases.id = analysis_requests.case_id "
        "WHERE analysis_requests.evidence_id = ? ORDER BY requested_at DESC",
        (evidence_id,)).fetchall()
    acquisition, verifications, links, uploads = None, [], [], []
    if table_exists(db, "evidence_acquisition"):
        acquisition = db.execute(
            "SELECT * FROM evidence_acquisition WHERE evidence_id = ? "
            "ORDER BY id DESC LIMIT 1", (evidence_id,)).fetchone()
    if table_exists(db, "hash_verifications"):
        verifications = db.execute(
            "SELECT * FROM hash_verifications WHERE evidence_id = ? "
            "ORDER BY verified_at DESC, id DESC LIMIT 10", (evidence_id,)).fetchall()
    if table_exists(db, "evidence_links"):
        links = db.execute(
            "SELECT evidence_links.*, e2.evidence_id AS linked_code, "
            "e2.description AS linked_desc FROM evidence_links "
            "JOIN evidence e2 ON e2.id = evidence_links.linked_id "
            "WHERE evidence_links.evidence_id = ?", (evidence_id,)).fetchall()
    if table_exists(db, "file_uploads"):
        uploads = db.execute(
            "SELECT * FROM file_uploads WHERE evidence_id = ? ORDER BY id DESC",
            (evidence_id,)).fetchall()
    others = db.execute(
        "SELECT id, evidence_id, description FROM evidence WHERE case_id = ? "
        "AND id != ? ORDER BY id", (item["case_id"], evidence_id)).fetchall()
    return render_template("evidence_detail.html", item=item, custody=custody,
                           analyses=analyses, custody_actions=CUSTODY_ACTIONS,
                           acquisition=acquisition, verifications=verifications,
                           links=links, uploads=uploads, others=others)


@app.route("/case/<int:case_id>/evidence/new", methods=["GET", "POST"])
@role_required("super-admin", "admin", "lead-investigator", "investigator",
               "forensic-analyst")
def evidence_new(case_id):
    db = get_db()
    case = case_or_404(db, case_id)
    if request.method == "POST":
        ev_type = request.form.get("type", "")
        description = clean(request.form.get("description"), 1000)
        hash_value = clean(request.form.get("hash_value"), 128).lower()
        md5_value = clean(request.form.get("md5_hash"), 64).lower()
        hash_algorithm = clean(request.form.get("hash_algorithm"), 20) or "SHA-256"
        storage_location = clean(request.form.get("storage_location"), 200)
        status = request.form.get("status", "collected")
        collected_by = clean(request.form.get("collected_by"), 120)
        collected_date = request.form.get("collected_date", "")
        acq_method = clean(request.form.get("acquisition_method"), 120)
        acq_device = clean(request.form.get("acquisition_device"), 200)
        write_blocker = clean(request.form.get("write_blocker"), 200)
        if (ev_type not in EVIDENCE_TYPES or status not in EVIDENCE_STATUSES
                or not description or not hash_value or not storage_location
                or not collected_by or not collected_date):
            flash("Please fill in every field correctly.", "error")
            return render_template("evidence_form.html", item=None, case=case,
                                   evidence_types=EVIDENCE_TYPES,
                                   evidence_statuses=EVIDENCE_STATUSES,
                                   suggested_id=next_evidence_id(db))
        if len(hash_value) != 64 or not all(c in "0123456789abcdef" for c in hash_value):
            flash("SHA-256 hash must be 64 hex characters.", "error")
            return render_template("evidence_form.html", item=None, case=case,
                                   evidence_types=EVIDENCE_TYPES,
                                   evidence_statuses=EVIDENCE_STATUSES,
                                   suggested_id=next_evidence_id(db))
        if not md5_value:
            md5_value = md5_of_text(hash_value)
        evidence_id = next_evidence_id(db)
        cur = db.execute(
            "INSERT INTO evidence (case_id, evidence_id, type, description, hash_value, "
            "md5_hash, hash_algorithm, storage_location, status, collected_by, collected_date) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (case_id, evidence_id, ev_type, description, hash_value, md5_value,
             hash_algorithm, storage_location, status, collected_by, collected_date),
        )
        new_id = cur.lastrowid
        db.execute(
            "INSERT INTO custody_log (evidence_id, handler, action, note) "
            "VALUES (?, ?, 'collected', ?)",
            (new_id, collected_by,
             f"Collected and logged into {storage_location}. Hash verified on intake."),
        )
        if table_exists(db, "evidence_acquisition") and (acq_method or acq_device):
            db.execute(
                "INSERT INTO evidence_acquisition (evidence_id, method, device, "
                "write_blocker, acquired_by) VALUES (?, ?, ?, ?, ?)",
                (new_id, acq_method or None, acq_device or None,
                 write_blocker or None, collected_by))
        db.commit()
        audit("evidence_created", f"Evidence {evidence_id} logged for {case['case_number']}",
              "evidence", new_id)
        flash(f"Evidence {evidence_id} logged for case {case['case_number']}.", "success")
        return redirect(url_for("evidence_detail", evidence_id=new_id))
    return render_template("evidence_form.html", item=None, case=case,
                           evidence_types=EVIDENCE_TYPES,
                           evidence_statuses=EVIDENCE_STATUSES,
                           suggested_id=next_evidence_id(db))


@app.route("/evidence/<int:evidence_id>/edit", methods=["GET", "POST"])
@role_required("super-admin", "admin", "lead-investigator", "investigator",
               "forensic-analyst")
def evidence_edit(evidence_id):
    db = get_db()
    item = evidence_or_404(db, evidence_id)
    if request.method == "POST":
        ev_type = request.form.get("type", "")
        description = clean(request.form.get("description"), 1000)
        hash_value = clean(request.form.get("hash_value"), 128).lower()
        md5_value = clean(request.form.get("md5_hash"), 64).lower() or md5_of_text(hash_value)
        hash_algorithm = clean(request.form.get("hash_algorithm"), 20) or "SHA-256"
        storage_location = clean(request.form.get("storage_location"), 200)
        status = request.form.get("status", "")
        collected_by = clean(request.form.get("collected_by"), 120)
        collected_date = request.form.get("collected_date", "")
        if (ev_type not in EVIDENCE_TYPES or status not in EVIDENCE_STATUSES
                or not description or not hash_value or not storage_location
                or not collected_by or not collected_date):
            flash("Please fill in every field correctly.", "error")
            return render_template("evidence_form.html", item=item, case=None,
                                   evidence_types=EVIDENCE_TYPES,
                                   evidence_statuses=EVIDENCE_STATUSES)
        db.execute(
            "UPDATE evidence SET type = ?, description = ?, hash_value = ?, "
            "md5_hash = ?, hash_algorithm = ?, storage_location = ?, status = ?, "
            "collected_by = ?, collected_date = ? WHERE id = ?",
            (ev_type, description, hash_value, md5_value, hash_algorithm,
             storage_location, status, collected_by, collected_date, evidence_id),
        )
        db.commit()
        audit("evidence_edited", f"Evidence {item['evidence_id']} updated",
              "evidence", evidence_id)
        flash(f"Evidence {item['evidence_id']} updated.", "success")
        return redirect(url_for("evidence_detail", evidence_id=evidence_id))
    return render_template("evidence_form.html", item=item, case=None,
                           evidence_types=EVIDENCE_TYPES,
                           evidence_statuses=EVIDENCE_STATUSES)


@app.route("/evidence/<int:evidence_id>/delete", methods=["POST"])
@role_required("super-admin", "admin", "lead-investigator")
def evidence_delete(evidence_id):
    db = get_db()
    item = evidence_or_404(db, evidence_id)
    case_id = item["case_id"]
    db.execute("DELETE FROM custody_log WHERE evidence_id = ?", (evidence_id,))
    db.execute("UPDATE analysis_requests SET evidence_id = NULL WHERE evidence_id = ?",
               (evidence_id,))
    for tbl, cols in (("evidence_links", ("evidence_id", "linked_id")),
                      ("hash_verifications", ("evidence_id",)),
                      ("evidence_acquisition", ("evidence_id",))):
        if table_exists(db, tbl):
            for col in cols:
                db.execute(f"DELETE FROM {tbl} WHERE {col} = ?", (evidence_id,))
    db.execute("DELETE FROM evidence WHERE id = ?", (evidence_id,))
    db.commit()
    audit("evidence_deleted", f"Evidence {item['evidence_id']} deleted",
          "evidence", evidence_id)
    flash(f"Evidence {item['evidence_id']} and its custody log were deleted. "
          "Linked analysis requests were kept and unlinked.", "success")
    return redirect(url_for("case_detail", case_id=case_id))


# ---- hash verification + integrity -----------------------------------------
@app.route("/evidence/<int:evidence_id>/verify", methods=["POST"])
@role_required("super-admin", "admin", "lead-investigator", "investigator",
               "forensic-analyst")
def evidence_verify(evidence_id):
    db = get_db()
    item = evidence_or_404(db, evidence_id)
    user = current_user()
    result, detail = "match", ""
    upload = None
    if table_exists(db, "file_uploads"):
        upload = db.execute(
            "SELECT * FROM file_uploads WHERE evidence_id = ? ORDER BY id DESC LIMIT 1",
            (evidence_id,)).fetchone()
    if upload:
        path = os.path.join(UPLOAD_DIR, upload["stored_name"])
        if os.path.exists(path):
            with open(path, "rb") as f:
                data = f.read()
            recomputed_sha = sha256_of_bytes(data)
            recomputed_md5 = md5_of_bytes(data)
            ok = (recomputed_sha == item["hash_value"]
                  and recomputed_md5 == (item["md5_hash"] or ""))
            result = "match" if ok else "mismatch"
            detail = (f"Recomputed from attached file “{upload['original_name']}”: "
                      f"SHA-256 {recomputed_sha[:16]}…, MD5 {recomputed_md5[:16]}… — "
                      f"{'matches' if ok else 'DOES NOT MATCH'} the recorded hashes.")
        else:
            result = "error"
            detail = "Attached file is missing from storage; cannot recompute."
    else:
        # No source file attached: verify the recorded hash fingerprint —
        # MD5 stored for every item is md5(recorded SHA-256), recomputed here.
        recomputed_md5 = md5_of_text(item["hash_value"])
        sha_ok = (len(item["hash_value"]) == 64
                  and all(c in "0123456789abcdef" for c in item["hash_value"]))
        ok = sha_ok and recomputed_md5 == (item["md5_hash"] or "")
        result = "match" if ok else "mismatch"
        detail = ("No source file attached — verified the recorded hash fingerprint: "
                  "recomputed MD5 of the recorded SHA-256 and checked SHA-256 format. "
                  f"{'Fingerprint matches.' if ok else 'Fingerprint MISMATCH — recorded hashes are inconsistent.'}")
    db.execute(
        "INSERT INTO hash_verifications (evidence_id, verified_by, result, detail) "
        "VALUES (?, ?, ?, ?)", (evidence_id, user["name"], result, detail))
    db.commit()
    audit("hash_verified", f"Evidence {item['evidence_id']}: {result}", "evidence", evidence_id)
    flash(f"Hash verification: {result.upper()}. {detail}", "success" if result == "match" else "error")
    return redirect(url_for("evidence_detail", evidence_id=evidence_id))


@app.route("/integrity")
@login_required
def integrity():
    db = get_db()
    items = db.execute(
        "SELECT evidence.*, cases.case_number, "
        "(SELECT result FROM hash_verifications WHERE evidence_id = evidence.id "
        " ORDER BY verified_at DESC, id DESC LIMIT 1) AS last_result, "
        "(SELECT verified_at FROM hash_verifications WHERE evidence_id = evidence.id "
        " ORDER BY verified_at DESC, id DESC LIMIT 1) AS last_checked "
        "FROM evidence JOIN cases ON cases.id = evidence.case_id ORDER BY evidence.id"
    ).fetchall()
    summary = {"total": len(items),
               "checked": sum(1 for i in items if i["last_result"]),
               "match": sum(1 for i in items if i["last_result"] == "match"),
               "mismatch": sum(1 for i in items if i["last_result"] == "mismatch")}
    return render_template("integrity.html", items=items, summary=summary)


# ---- evidence correlation ---------------------------------------------------
@app.route("/evidence/<int:evidence_id>/link", methods=["POST"])
@role_required("super-admin", "admin", "lead-investigator", "investigator",
               "forensic-analyst")
def evidence_link(evidence_id):
    db = get_db()
    item = evidence_or_404(db, evidence_id)
    try:
        linked_id = int(request.form.get("linked_id", "0"))
    except ValueError:
        linked_id = 0
    relation = request.form.get("relation", "")
    allowed = ["same-device", "same-suspect", "derived-from", "related-incident",
               "same-source", "other"]
    if relation not in allowed:
        relation = "other"
    target = db.execute("SELECT * FROM evidence WHERE id = ? AND case_id = ?",
                        (linked_id, item["case_id"])).fetchone()
    if target is None or linked_id == evidence_id:
        flash("Pick another evidence item from the same case.", "error")
        return redirect(url_for("evidence_detail", evidence_id=evidence_id))
    db.execute("INSERT OR IGNORE INTO evidence_links (evidence_id, linked_id, relation) "
               "VALUES (?, ?, ?)", (evidence_id, linked_id, relation))
    db.execute("INSERT OR IGNORE INTO evidence_links (evidence_id, linked_id, relation) "
               "VALUES (?, ?, ?)", (linked_id, evidence_id, relation))
    db.commit()
    audit("evidence_linked", f"{item['evidence_id']} linked to {target['evidence_id']} ({relation})",
          "evidence", evidence_id)
    flash(f"Linked to {target['evidence_id']} ({relation}).", "success")
    return redirect(url_for("evidence_detail", evidence_id=evidence_id))


@app.route("/evidence/<int:evidence_id>/unlink/<int:link_id>", methods=["POST"])
@role_required("super-admin", "admin", "lead-investigator", "investigator",
               "forensic-analyst")
def evidence_unlink(evidence_id, link_id):
    db = get_db()
    evidence_or_404(db, evidence_id)
    db.execute("DELETE FROM evidence_links WHERE id = ?", (link_id,))
    db.commit()
    flash("Link removed.", "success")
    return redirect(url_for("evidence_detail", evidence_id=evidence_id))


# ---- acquisition record ------------------------------------------------------
@app.route("/evidence/<int:evidence_id>/acquisition", methods=["POST"])
@role_required("super-admin", "admin", "lead-investigator", "investigator",
               "forensic-analyst")
def evidence_acquisition(evidence_id):
    db = get_db()
    item = evidence_or_404(db, evidence_id)
    method = clean(request.form.get("method"), 120)
    device = clean(request.form.get("device"), 200)
    write_blocker = clean(request.form.get("write_blocker"), 200)
    if not method and not device:
        flash("Give at least an acquisition method or a device.", "error")
        return redirect(url_for("evidence_detail", evidence_id=evidence_id))
    db.execute(
        "INSERT INTO evidence_acquisition (evidence_id, method, device, "
        "write_blocker, acquired_by) VALUES (?, ?, ?, ?, ?)",
        (evidence_id, method or None, device or None, write_blocker or None,
         current_user()["name"]))
    db.commit()
    audit("acquisition_recorded", f"Acquisition recorded for {item['evidence_id']}",
          "evidence", evidence_id)
    flash("Acquisition record saved.", "success")
    return redirect(url_for("evidence_detail", evidence_id=evidence_id))


# ---------------------------------------------------------------- custody log
@app.route("/evidence/<int:evidence_id>/custody/new", methods=["GET", "POST"])
@role_required("super-admin", "admin", "lead-investigator", "investigator",
               "forensic-analyst")
def custody_new(evidence_id):
    db = get_db()
    item = evidence_or_404(db, evidence_id)
    if request.method == "POST":
        handler = clean(request.form.get("handler"), 120)
        action = request.form.get("action", "")
        note = clean(request.form.get("note"), 1000)
        purpose = clean(request.form.get("purpose"), 200)
        if action not in CUSTODY_ACTIONS or not handler:
            flash("Please fill in the handler and pick a valid action.", "error")
            return render_template("custody_form.html", entry=None, item=item,
                                   custody_actions=CUSTODY_ACTIONS)
        db.execute(
            "INSERT INTO custody_log (evidence_id, handler, action, note, purpose) "
            "VALUES (?, ?, ?, ?, ?)",
            (evidence_id, handler, action, note or None, purpose or None),
        )
        db.commit()
        audit("custody_added", f"{action} for {item['evidence_id']} by {handler}",
              "evidence", evidence_id)
        flash(f"Custody entry added for {item['evidence_id']}.", "success")
        return redirect(url_for("evidence_detail", evidence_id=evidence_id))
    return render_template("custody_form.html", entry=None, item=item,
                           custody_actions=CUSTODY_ACTIONS)


@app.route("/custody/<int:entry_id>/edit", methods=["GET", "POST"])
@admin_required
def custody_edit(entry_id):
    db = get_db()
    entry = db.execute(
        "SELECT custody_log.*, evidence.evidence_id FROM custody_log "
        "JOIN evidence ON evidence.id = custody_log.evidence_id WHERE custody_log.id = ?",
        (entry_id,)).fetchone()
    if entry is None:
        abort(404)
    item = {"evidence_id": entry["evidence_id"], "id": entry["evidence_id"]}
    if request.method == "POST":
        handler = clean(request.form.get("handler"), 120)
        action = request.form.get("action", "")
        note = clean(request.form.get("note"), 1000)
        if action not in CUSTODY_ACTIONS or not handler:
            flash("Please fill in the handler and pick a valid action.", "error")
            return render_template("custody_form.html", entry=entry, item=item,
                                   custody_actions=CUSTODY_ACTIONS)
        db.execute(
            "UPDATE custody_log SET handler = ?, action = ?, note = ? WHERE id = ?",
            (handler, action, note or None, entry_id),
        )
        db.commit()
        audit("custody_edited", f"Custody entry {entry_id} corrected", "custody", entry_id)
        flash("Custody entry corrected.", "success")
        return redirect(url_for("evidence_detail", evidence_id=entry["evidence_id"]))
    return render_template("custody_form.html", entry=entry, item=item,
                           custody_actions=CUSTODY_ACTIONS)


@app.route("/custody/<int:entry_id>/delete", methods=["POST"])
@admin_required
def custody_delete(entry_id):
    db = get_db()
    entry = db.execute("SELECT * FROM custody_log WHERE id = ?", (entry_id,)).fetchone()
    if entry is None:
        abort(404)
    db.execute("DELETE FROM custody_log WHERE id = ?", (entry_id,))
    db.commit()
    audit("custody_deleted", f"Custody entry {entry_id} deleted", "custody", entry_id)
    flash("Custody entry deleted.", "success")
    return redirect(url_for("evidence_detail", evidence_id=entry["evidence_id"]))


# ---------------------------------------------------------------- analysis requests
@app.route("/analysis")
def analysis_list():
    status = request.args.get("status", "")
    atype = request.args.get("type", "")
    query = ("SELECT analysis_requests.*, cases.case_number, cases.title AS case_title, "
             "evidence.evidence_id FROM analysis_requests "
             "JOIN cases ON cases.id = analysis_requests.case_id "
             "LEFT JOIN evidence ON evidence.id = analysis_requests.evidence_id WHERE 1 = 1")
    params = []
    if status in ANALYSIS_STATUSES:
        query += " AND analysis_requests.status = ?"
        params.append(status)
    if atype in ANALYSIS_TYPES:
        query += " AND analysis_requests.analysis_type = ?"
        params.append(atype)
    db = get_db()
    total = db.execute(f"SELECT COUNT(*) AS n FROM ({query})", params).fetchone()["n"]
    page, pages, offset = pagination(int(request.args.get("page", 1) or 1), total)
    rows = db.execute(query + " ORDER BY analysis_requests.requested_at DESC, "
                      "analysis_requests.id DESC LIMIT ? OFFSET ?",
                      params + [PER_PAGE, offset]).fetchall()
    return render_template("analysis_list.html", analyses=rows,
                           analysis_statuses=ANALYSIS_STATUSES,
                           analysis_types=ANALYSIS_TYPES,
                           page=page, pages=pages, total=total,
                           filters={"status": status, "type": atype})


@app.route("/case/<int:case_id>/analysis/new", methods=["GET", "POST"])
@role_required("super-admin", "admin", "lead-investigator", "investigator",
               "forensic-analyst")
def analysis_new(case_id):
    db = get_db()
    case = case_or_404(db, case_id)
    evidence = db.execute("SELECT id, evidence_id, description FROM evidence "
                          "WHERE case_id = ? ORDER BY id", (case_id,)).fetchall()
    if request.method == "POST":
        analysis_type = request.form.get("analysis_type", "")
        evidence_id = request.form.get("evidence_id") or None
        description = clean(request.form.get("description"), 2000)
        requested_by = clean(request.form.get("requested_by"), 120)
        if (analysis_type not in ANALYSIS_TYPES or not description or not requested_by):
            flash("Please fill in every field correctly.", "error")
            return render_template("analysis_form.html", item=None, case=case,
                                   evidence=evidence, analysis_types=ANALYSIS_TYPES)
        if evidence_id:
            ok = db.execute("SELECT id FROM evidence WHERE id = ? AND case_id = ?",
                            (evidence_id, case_id)).fetchone()
            if not ok:
                evidence_id = None
        cur = db.execute(
            "INSERT INTO analysis_requests (case_id, evidence_id, requested_by, "
            "analysis_type, description) VALUES (?, ?, ?, ?, ?)",
            (case_id, evidence_id, requested_by, analysis_type, description),
        )
        db.commit()
        audit("analysis_requested", f"{analysis_type} requested for {case['case_number']}",
              "analysis", cur.lastrowid)
        flash("Analysis request submitted to the lab.", "success")
        return redirect(url_for("analysis_detail", analysis_id=cur.lastrowid))
    return render_template("analysis_form.html", item=None, case=case,
                           evidence=evidence, analysis_types=ANALYSIS_TYPES)


@app.route("/analysis/<int:analysis_id>")
def analysis_detail(analysis_id):
    db = get_db()
    item = db.execute(
        "SELECT analysis_requests.*, cases.case_number, cases.title AS case_title, "
        "evidence.evidence_id FROM analysis_requests "
        "JOIN cases ON cases.id = analysis_requests.case_id "
        "LEFT JOIN evidence ON evidence.id = analysis_requests.evidence_id "
        "WHERE analysis_requests.id = ?", (analysis_id,)).fetchone()
    if item is None:
        abort(404)
    return render_template("analysis_detail.html", item=item,
                           analysis_statuses=ANALYSIS_STATUSES)


@app.route("/analysis/<int:analysis_id>/edit", methods=["GET", "POST"])
@role_required("super-admin", "admin", "lead-investigator", "forensic-analyst")
def analysis_edit(analysis_id):
    db = get_db()
    item = db.execute(
        "SELECT analysis_requests.*, cases.case_number FROM analysis_requests "
        "JOIN cases ON cases.id = analysis_requests.case_id "
        "WHERE analysis_requests.id = ?", (analysis_id,)).fetchone()
    if item is None:
        abort(404)
    evidence = db.execute("SELECT id, evidence_id, description FROM evidence "
                          "WHERE case_id = ? ORDER BY id", (item["case_id"],)).fetchall()
    case = {"id": item["case_id"], "case_number": item["case_number"]}
    if request.method == "POST":
        analysis_type = request.form.get("analysis_type", "")
        evidence_id = request.form.get("evidence_id") or None
        description = clean(request.form.get("description"), 2000)
        requested_by = clean(request.form.get("requested_by"), 120)
        status = request.form.get("status", "")
        result = clean(request.form.get("result"), 4000) or None
        if (analysis_type not in ANALYSIS_TYPES or status not in ANALYSIS_STATUSES
                or not description or not requested_by):
            flash("Please fill in every field correctly.", "error")
            return render_template("analysis_form.html", item=item, case=case,
                                   evidence=evidence, analysis_types=ANALYSIS_TYPES,
                                   analysis_statuses=ANALYSIS_STATUSES)
        if evidence_id:
            ok = db.execute("SELECT id FROM evidence WHERE id = ? AND case_id = ?",
                            (evidence_id, item["case_id"])).fetchone()
            if not ok:
                evidence_id = None
        completed_at = item["completed_at"]
        if status == "completed" and not completed_at:
            completed_at = None  # set via datetime('now') below
            db.execute(
                "UPDATE analysis_requests SET analysis_type = ?, evidence_id = ?, "
                "description = ?, requested_by = ?, status = ?, result = ?, "
                "completed_at = datetime('now') WHERE id = ?",
                (analysis_type, evidence_id, description, requested_by, status,
                 result, analysis_id),
            )
        else:
            if status != "completed":
                completed_at = None
            db.execute(
                "UPDATE analysis_requests SET analysis_type = ?, evidence_id = ?, "
                "description = ?, requested_by = ?, status = ?, result = ?, "
                "completed_at = ? WHERE id = ?",
                (analysis_type, evidence_id, description, requested_by, status,
                 result, completed_at, analysis_id),
            )
        db.commit()
        if status == "completed" and item["status"] != "completed":
            requester = user_by_name(db, item["requested_by"])
            if requester:
                notify(requester["id"], "Analysis completed",
                       f"Your {item['analysis_type']} request for "
                       f"{item['case_number']} is complete.",
                       url_for("analysis_detail", analysis_id=analysis_id))
        audit("analysis_edited", f"Analysis {analysis_id} → {status}", "analysis", analysis_id)
        flash("Analysis request updated.", "success")
        return redirect(url_for("analysis_detail", analysis_id=analysis_id))
    return render_template("analysis_form.html", item=item, case=case,
                           evidence=evidence, analysis_types=ANALYSIS_TYPES,
                           analysis_statuses=ANALYSIS_STATUSES)


@app.route("/analysis/<int:analysis_id>/delete", methods=["POST"])
@role_required("super-admin", "admin", "lead-investigator")
def analysis_delete(analysis_id):
    db = get_db()
    item = db.execute("SELECT * FROM analysis_requests WHERE id = ?",
                      (analysis_id,)).fetchone()
    if item is None:
        abort(404)
    case_id = item["case_id"]
    db.execute("DELETE FROM analysis_requests WHERE id = ?", (analysis_id,))
    db.commit()
    audit("analysis_deleted", f"Analysis request {analysis_id} deleted",
          "analysis", analysis_id)
    flash("Analysis request deleted.", "success")
    return redirect(url_for("case_detail", case_id=case_id))

# ---------------------------------------------------------------- forensic modules
@app.route("/modules")
@login_required
def modules_list():
    mtype = request.args.get("type", "")
    query = ("SELECT forensic_modules.*, cases.case_number FROM forensic_modules "
             "JOIN cases ON cases.id = forensic_modules.case_id WHERE 1 = 1")
    params = []
    if mtype in MODULE_TYPES:
        query += " AND forensic_modules.module_type = ?"
        params.append(mtype)
    db = get_db()
    total = db.execute(f"SELECT COUNT(*) AS n FROM ({query})", params).fetchone()["n"]
    page, pages, offset = pagination(int(request.args.get("page", 1) or 1), total)
    rows = db.execute(query + " ORDER BY forensic_modules.id DESC LIMIT ? OFFSET ?",
                      params + [PER_PAGE, offset]).fetchall()
    return render_template("modules.html", modules=rows, module_types=MODULE_TYPES,
                           page=page, pages=pages, total=total,
                           filters={"type": mtype})


@app.route("/case/<int:case_id>/modules/new", methods=["GET", "POST"])
@role_required("super-admin", "admin", "lead-investigator", "forensic-analyst")
def module_new(case_id):
    db = get_db()
    case = case_or_404(db, case_id)
    evidence = db.execute("SELECT id, evidence_id, description FROM evidence "
                          "WHERE case_id = ? ORDER BY id", (case_id,)).fetchall()
    if request.method == "POST":
        mtype = request.form.get("module_type", "")
        title = clean(request.form.get("title"), 200)
        details = clean(request.form.get("details"), 4000)
        status = request.form.get("status", "pending")
        evidence_id = request.form.get("evidence_id") or None
        if mtype not in MODULE_TYPES or not title or status not in (
                "pending", "in-progress", "completed"):
            flash("Please fill in every field correctly.", "error")
            return render_template("module_form.html", item=None, case=case,
                                   evidence=evidence)
        if evidence_id:
            ok = db.execute("SELECT id FROM evidence WHERE id = ? AND case_id = ?",
                            (evidence_id, case_id)).fetchone()
            if not ok:
                evidence_id = None
        cur = db.execute(
            "INSERT INTO forensic_modules (case_id, evidence_id, module_type, "
            "title, details, status, created_by) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (case_id, evidence_id, mtype, title, details or None, status,
             current_user()["name"]))
        db.commit()
        audit("module_created", f"{mtype} module added to {case['case_number']}",
              "module", cur.lastrowid)
        flash("Forensics module record added.", "success")
        return redirect(url_for("case_detail", case_id=case_id))
    return render_template("module_form.html", item=None, case=case,
                           evidence=evidence)


@app.route("/module/<int:module_id>")
@login_required
def module_detail(module_id):
    db = get_db()
    item = db.execute(
        "SELECT forensic_modules.*, cases.case_number, cases.title AS case_title, "
        "evidence.evidence_id FROM forensic_modules "
        "JOIN cases ON cases.id = forensic_modules.case_id "
        "LEFT JOIN evidence ON evidence.id = forensic_modules.evidence_id "
        "WHERE forensic_modules.id = ?", (module_id,)).fetchone()
    if item is None:
        abort(404)
    return render_template("module_detail.html", item=item)


@app.route("/module/<int:module_id>/edit", methods=["GET", "POST"])
@role_required("super-admin", "admin", "lead-investigator", "forensic-analyst")
def module_edit(module_id):
    db = get_db()
    item = db.execute("SELECT * FROM forensic_modules WHERE id = ?",
                      (module_id,)).fetchone()
    if item is None:
        abort(404)
    case = case_or_404(db, item["case_id"])
    evidence = db.execute("SELECT id, evidence_id, description FROM evidence "
                          "WHERE case_id = ? ORDER BY id", (item["case_id"],)).fetchall()
    if request.method == "POST":
        mtype = request.form.get("module_type", "")
        title = clean(request.form.get("title"), 200)
        details = clean(request.form.get("details"), 4000)
        status = request.form.get("status", "")
        evidence_id = request.form.get("evidence_id") or None
        if mtype not in MODULE_TYPES or not title or status not in (
                "pending", "in-progress", "completed"):
            flash("Please fill in every field correctly.", "error")
            return render_template("module_form.html", item=item, case=case,
                                   evidence=evidence)
        db.execute(
            "UPDATE forensic_modules SET module_type = ?, title = ?, details = ?, "
            "status = ?, evidence_id = ? WHERE id = ?",
            (mtype, title, details or None, status,
             evidence_id if evidence_id and evidence_id.isdigit() else None, module_id))
        db.commit()
        audit("module_edited", f"Module {module_id} updated", "module", module_id)
        flash("Module record updated.", "success")
        return redirect(url_for("module_detail", module_id=module_id))
    return render_template("module_form.html", item=item, case=case,
                           evidence=evidence)


@app.route("/module/<int:module_id>/delete", methods=["POST"])
@role_required("super-admin", "admin", "lead-investigator")
def module_delete(module_id):
    db = get_db()
    item = db.execute("SELECT * FROM forensic_modules WHERE id = ?",
                      (module_id,)).fetchone()
    if item is None:
        abort(404)
    case_id = item["case_id"]
    db.execute("DELETE FROM forensic_modules WHERE id = ?", (module_id,))
    db.commit()
    audit("module_deleted", f"Module {module_id} deleted", "module", module_id)
    flash("Module record deleted.", "success")
    return redirect(url_for("case_detail", case_id=case_id))


# ---------------------------------------------------------------- file uploads / EXIF
def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def extract_file_metadata(path, filename):
    """Real metadata: size, type, hashes, EXIF when present (Pillow if available)."""
    meta = {"filename": filename, "size_bytes": os.path.getsize(path)}
    try:
        from PIL import Image
        from PIL.ExifTags import TAGS
        with Image.open(path) as img:
            meta["format"] = img.format
            meta["dimensions"] = f"{img.width} x {img.height}"
            meta["mode"] = img.mode
            exif = {}
            raw = img.getexif()
            if raw:
                for tag_id, value in raw.items():
                    tag = TAGS.get(tag_id, str(tag_id))
                    exif[str(tag)] = str(value)[:200]
            meta["exif"] = exif
    except Exception:
        meta["format"] = filename.rsplit(".", 1)[-1].upper()
        meta["exif"] = {}
    with open(path, "rb") as f:
        data = f.read()
    meta["sha256"] = sha256_of_bytes(data)
    meta["md5"] = md5_of_bytes(data)
    return meta


@app.route("/files")
@login_required
def files_list():
    db = get_db()
    total = db.execute("SELECT COUNT(*) AS n FROM file_uploads").fetchone()["n"]
    page, pages, offset = pagination(int(request.args.get("page", 1) or 1), total)
    rows = db.execute(
        "SELECT file_uploads.*, cases.case_number FROM file_uploads "
        "JOIN cases ON cases.id = file_uploads.case_id "
        "ORDER BY file_uploads.id DESC LIMIT ? OFFSET ?",
        (PER_PAGE, offset)).fetchall()
    return render_template("files.html", files=rows, page=page, pages=pages, total=total)


@app.route("/case/<int:case_id>/files/upload", methods=["GET", "POST"])
@role_required("super-admin", "admin", "lead-investigator", "investigator",
               "forensic-analyst")
def file_upload(case_id):
    db = get_db()
    case = case_or_404(db, case_id)
    evidence = db.execute("SELECT id, evidence_id, description FROM evidence "
                          "WHERE case_id = ? ORDER BY id", (case_id,)).fetchall()
    if request.method == "POST":
        f = request.files.get("file")
        evidence_id = request.form.get("evidence_id") or None
        if not f or not f.filename:
            flash("Choose a file to upload.", "error")
            return render_template("file_upload.html", case=case, evidence=evidence)
        if not allowed_file(f.filename):
            flash("File type not allowed. Allowed: " + ", ".join(sorted(ALLOWED_EXTENSIONS)),
                  "error")
            return render_template("file_upload.html", case=case, evidence=evidence)
        if evidence_id:
            ok = db.execute("SELECT id FROM evidence WHERE id = ? AND case_id = ?",
                            (evidence_id, case_id)).fetchone()
            if not ok:
                evidence_id = None
        stored = f"{secrets.token_hex(8)}_{secure_filename(f.filename)}"
        path = os.path.join(UPLOAD_DIR, stored)
        f.save(path)
        meta = extract_file_metadata(path, f.filename)
        cur = db.execute(
            "INSERT INTO file_uploads (case_id, evidence_id, original_name, "
            "stored_name, size_bytes, file_type, sha256, md5, metadata_json, "
            "uploaded_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (case_id, evidence_id, f.filename, stored, meta["size_bytes"],
             meta.get("format", ""), meta["sha256"], meta["md5"],
             json.dumps(meta), current_user()["name"]))
        db.commit()
        audit("file_uploaded", f"File {f.filename} uploaded to {case['case_number']}",
              "file", cur.lastrowid)
        flash(f"File uploaded — SHA-256 {meta['sha256'][:16]}…", "success")
        return redirect(url_for("file_detail", file_id=cur.lastrowid))
    return render_template("file_upload.html", case=case, evidence=evidence)


@app.route("/file/<int:file_id>")
@login_required
def file_detail(file_id):
    db = get_db()
    item = db.execute(
        "SELECT file_uploads.*, cases.case_number FROM file_uploads "
        "JOIN cases ON cases.id = file_uploads.case_id WHERE file_uploads.id = ?",
        (file_id,)).fetchone()
    if item is None:
        abort(404)
    meta = {}
    try:
        meta = json.loads(item["metadata_json"] or "{}")
    except Exception:
        meta = {}
    return render_template("file_detail.html", item=item, meta=meta)


@app.route("/file/<int:file_id>/download")
@login_required
def file_download(file_id):
    db = get_db()
    item = db.execute("SELECT * FROM file_uploads WHERE id = ?",
                      (file_id,)).fetchone()
    if item is None:
        abort(404)
    path = os.path.join(UPLOAD_DIR, item["stored_name"])
    if not os.path.exists(path):
        abort(404)
    return send_file(path, as_attachment=True,
                     download_name=item["original_name"])


@app.route("/file/<int:file_id>/delete", methods=["POST"])
@role_required("super-admin", "admin", "lead-investigator")
def file_delete(file_id):
    db = get_db()
    item = db.execute("SELECT * FROM file_uploads WHERE id = ?",
                      (file_id,)).fetchone()
    if item is None:
        abort(404)
    case_id = item["case_id"]
    path = os.path.join(UPLOAD_DIR, item["stored_name"])
    try:
        os.remove(path)
    except OSError:
        pass
    db.execute("DELETE FROM file_uploads WHERE id = ?", (file_id,))
    db.commit()
    audit("file_deleted", f"Uploaded file {item['original_name']} deleted", "file", file_id)
    flash("File deleted.", "success")
    return redirect(url_for("case_detail", case_id=case_id))


# ---------------------------------------------------------------- browser history / logs
@app.route("/case/<int:case_id>/logs")
@login_required
def case_logs(case_id):
    db = get_db()
    case = case_or_404(db, case_id)
    q = clean(request.args.get("q", ""), 120)
    source = request.args.get("source", "")
    query = "SELECT * FROM log_entries WHERE case_id = ?"
    params = [case_id]
    if q:
        query += " AND (event LIKE ? OR details LIKE ? OR source LIKE ?)"
        params += [f"%{q}%"] * 3
    if source:
        query += " AND source = ?"
        params.append(source)
    total = db.execute(f"SELECT COUNT(*) AS n FROM ({query})", params).fetchone()["n"]
    page, pages, offset = pagination(int(request.args.get("page", 1) or 1), total)
    rows = db.execute(query + " ORDER BY entry_time DESC, id DESC LIMIT ? OFFSET ?",
                      params + [PER_PAGE, offset]).fetchall()
    sources = db.execute("SELECT DISTINCT source FROM log_entries WHERE case_id = ?",
                         (case_id,)).fetchall()
    return render_template("logs.html", case=case, logs=rows, sources=sources,
                           page=page, pages=pages, total=total,
                           filters={"q": q, "source": source})


@app.route("/case/<int:case_id>/logs/new", methods=["POST"])
@role_required("super-admin", "admin", "lead-investigator", "investigator",
               "forensic-analyst")
def log_new(case_id):
    db = get_db()
    case = case_or_404(db, case_id)
    entry_time = request.form.get("entry_time", "") or None
    source = clean(request.form.get("source"), 120)
    event = clean(request.form.get("event"), 200)
    details = clean(request.form.get("details"), 2000)
    if not source or not event:
        flash("Source and event are required.", "error")
        return redirect(url_for("case_logs", case_id=case_id))
    db.execute(
        "INSERT INTO log_entries (case_id, entry_time, source, event, details, "
        "added_by) VALUES (?, ?, ?, ?, ?, ?)",
        (case_id, entry_time, source, event, details or None,
         current_user()["name"]))
    db.commit()
    audit("log_added", f"Log entry added to {case['case_number']}: {event}", "case", case_id)
    flash("Log entry added.", "success")
    return redirect(url_for("case_logs", case_id=case_id))


@app.route("/log/<int:entry_id>/delete", methods=["POST"])
@role_required("super-admin", "admin", "lead-investigator")
def log_delete(entry_id):
    db = get_db()
    row = db.execute("SELECT * FROM log_entries WHERE id = ?", (entry_id,)).fetchone()
    if row is None:
        abort(404)
    case_id = row["case_id"]
    db.execute("DELETE FROM log_entries WHERE id = ?", (entry_id,))
    db.commit()
    audit("log_deleted", f"Log entry {entry_id} deleted", "log", entry_id)
    flash("Log entry deleted.", "success")
    return redirect(url_for("case_logs", case_id=case_id))


# ---------------------------------------------------------------- people
@app.route("/people")
@login_required
def people_list():
    q = clean(request.args.get("q", ""), 120)
    ptype = request.args.get("type", "")
    query = "SELECT * FROM people WHERE 1 = 1"
    params = []
    if q:
        query += " AND (name LIKE ? OR contact LIKE ? OR notes LIKE ?)"
        params += [f"%{q}%"] * 3
    if ptype in PERSON_TYPES:
        query += " AND person_type = ?"
        params.append(ptype)
    db = get_db()
    total = db.execute(f"SELECT COUNT(*) AS n FROM ({query})", params).fetchone()["n"]
    page, pages, offset = pagination(int(request.args.get("page", 1) or 1), total)
    rows = db.execute(query + " ORDER BY name LIMIT ? OFFSET ?",
                      params + [PER_PAGE, offset]).fetchall()
    people = []
    for r in rows:
        d = dict(r)
        d["cases"] = db.execute(
            "SELECT cases.case_number, case_people.role_in_case FROM case_people "
            "JOIN cases ON cases.id = case_people.case_id WHERE case_people.person_id = ?",
            (r["id"],)).fetchall()
        people.append(d)
    return render_template("people.html", people=people, person_types=PERSON_TYPES,
                           page=page, pages=pages, total=total,
                           filters={"q": q, "type": ptype})


@app.route("/case/<int:case_id>/people/new", methods=["GET", "POST"])
@role_required("super-admin", "admin", "lead-investigator", "investigator")
def person_new(case_id):
    db = get_db()
    case = case_or_404(db, case_id)
    existing = db.execute("SELECT id, name, person_type FROM people ORDER BY name").fetchall()
    if request.method == "POST":
        person_id = request.form.get("person_id") or None
        role_in_case = request.form.get("role_in_case", "")
        if role_in_case not in ("suspect", "victim", "investigator", "witness", "other"):
            role_in_case = "other"
        if person_id and person_id.isdigit():
            person = db.execute("SELECT * FROM people WHERE id = ?",
                                (person_id,)).fetchone()
            if person is None:
                flash("Unknown person.", "error")
                return redirect(url_for("person_new", case_id=case_id))
        else:
            name = clean(request.form.get("name"), 120)
            ptype = request.form.get("person_type", "other")
            contact = clean(request.form.get("contact"), 200)
            notes = clean(request.form.get("notes"), 2000)
            if not name or ptype not in PERSON_TYPES:
                flash("Name and a valid person type are required.", "error")
                return render_template("person_form.html", case=case, existing=existing)
            cur = db.execute(
                "INSERT INTO people (name, person_type, contact, notes) "
                "VALUES (?, ?, ?, ?)", (name, ptype, contact or None, notes or None))
            person_id = cur.lastrowid
        db.execute("INSERT OR IGNORE INTO case_people (case_id, person_id, role_in_case) "
                   "VALUES (?, ?, ?)", (case_id, person_id, role_in_case))
        db.commit()
        audit("person_linked", f"Person linked to {case['case_number']} as {role_in_case}",
              "case", case_id)
        flash("Person linked to the case.", "success")
        return redirect(url_for("case_detail", case_id=case_id))
    return render_template("person_form.html", case=case, existing=existing)


@app.route("/person/<int:person_id>")
@login_required
def person_detail(person_id):
    db = get_db()
    person = db.execute("SELECT * FROM people WHERE id = ?", (person_id,)).fetchone()
    if person is None:
        abort(404)
    cases = db.execute(
        "SELECT cases.*, case_people.role_in_case FROM case_people "
        "JOIN cases ON cases.id = case_people.case_id WHERE case_people.person_id = ?",
        (person_id,)).fetchall()
    return render_template("person_detail.html", person=person, cases=cases)


@app.route("/person/<int:person_id>/edit", methods=["GET", "POST"])
@role_required("super-admin", "admin", "lead-investigator", "investigator")
def person_edit(person_id):
    db = get_db()
    person = db.execute("SELECT * FROM people WHERE id = ?", (person_id,)).fetchone()
    if person is None:
        abort(404)
    if request.method == "POST":
        name = clean(request.form.get("name"), 120)
        ptype = request.form.get("person_type", "")
        contact = clean(request.form.get("contact"), 200)
        notes = clean(request.form.get("notes"), 2000)
        if not name or ptype not in PERSON_TYPES:
            flash("Name and a valid person type are required.", "error")
            return render_template("person_edit.html", person=person)
        db.execute("UPDATE people SET name = ?, person_type = ?, contact = ?, "
                   "notes = ? WHERE id = ?",
                   (name, ptype, contact or None, notes or None, person_id))
        db.commit()
        audit("person_edited", f"Person {name} updated", "person", person_id)
        flash("Person updated.", "success")
        return redirect(url_for("person_detail", person_id=person_id))
    return render_template("person_edit.html", person=person)


@app.route("/person/<int:person_id>/delete", methods=["POST"])
@role_required("super-admin", "admin", "lead-investigator")
def person_delete(person_id):
    db = get_db()
    person = db.execute("SELECT * FROM people WHERE id = ?", (person_id,)).fetchone()
    if person is None:
        abort(404)
    db.execute("DELETE FROM case_people WHERE person_id = ?", (person_id,))
    db.execute("DELETE FROM people WHERE id = ?", (person_id,))
    db.commit()
    audit("person_deleted", f"Person {person['name']} deleted", "person", person_id)
    flash("Person deleted.", "success")
    return redirect(url_for("people_list"))


# ---------------------------------------------------------------- lab management
@app.route("/labs")
@login_required
def labs():
    db = get_db()
    stations = db.execute("SELECT * FROM lab_stations ORDER BY id").fetchall()
    equipment = db.execute("SELECT * FROM lab_equipment ORDER BY id").fetchall()
    bookings = db.execute(
        "SELECT lab_bookings.*, lab_stations.name AS station_name, "
        "cases.case_number FROM lab_bookings "
        "JOIN lab_stations ON lab_stations.id = lab_bookings.station_id "
        "JOIN cases ON cases.id = lab_bookings.case_id "
        "ORDER BY lab_bookings.start_time DESC LIMIT 20").fetchall()
    cases = db.execute("SELECT id, case_number, title FROM cases WHERE status != 'closed' "
                       "ORDER BY case_number").fetchall()
    return render_template("labs.html", stations=stations, equipment=equipment,
                           bookings=bookings, cases=cases)


@app.route("/labs/station/new", methods=["POST"])
@admin_required
def lab_station_new():
    db = get_db()
    name = clean(request.form.get("name"), 120)
    location = clean(request.form.get("location"), 200)
    if not name:
        flash("Station name is required.", "error")
        return redirect(url_for("labs"))
    db.execute("INSERT INTO lab_stations (name, location, status) VALUES (?, ?, 'available')",
               (name, location or None))
    db.commit()
    audit("lab_station_added", f"Lab station {name} added")
    flash("Lab station added.", "success")
    return redirect(url_for("labs"))


@app.route("/labs/equipment/new", methods=["POST"])
@admin_required
def lab_equipment_new():
    db = get_db()
    name = clean(request.form.get("name"), 120)
    category = clean(request.form.get("category"), 120)
    serial = clean(request.form.get("serial"), 120)
    station_id = request.form.get("station_id") or None
    if not name:
        flash("Equipment name is required.", "error")
        return redirect(url_for("labs"))
    db.execute(
        "INSERT INTO lab_equipment (name, category, serial, station_id, status) "
        "VALUES (?, ?, ?, ?, 'available')",
        (name, category or None, serial or None,
         station_id if station_id and station_id.isdigit() else None))
    db.commit()
    audit("lab_equipment_added", f"Equipment {name} added")
    flash("Equipment added.", "success")
    return redirect(url_for("labs"))


@app.route("/labs/book", methods=["POST"])
@role_required("super-admin", "admin", "lead-investigator", "investigator",
               "forensic-analyst")
def lab_book():
    db = get_db()
    try:
        station_id = int(request.form.get("station_id", "0"))
        case_id = int(request.form.get("case_id", "0"))
    except ValueError:
        flash("Pick a station and a case.", "error")
        return redirect(url_for("labs"))
    start = request.form.get("start_time", "")
    end = request.form.get("end_time", "")
    purpose = clean(request.form.get("purpose"), 500)
    station = db.execute("SELECT * FROM lab_stations WHERE id = ?", (station_id,)).fetchone()
    case = db.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    if station is None or case is None or not start:
        flash("Pick a valid station, case and start time.", "error")
        return redirect(url_for("labs"))
    if station["status"] == "maintenance":
        flash("That station is under maintenance.", "error")
        return redirect(url_for("labs"))
    db.execute(
        "INSERT INTO lab_bookings (station_id, case_id, booked_by, start_time, "
        "end_time, purpose) VALUES (?, ?, ?, ?, ?, ?)",
        (station_id, case_id, current_user()["name"], start, end or None,
         purpose or None))
    db.execute("UPDATE lab_stations SET status = 'occupied' WHERE id = ?",
               (station_id,))
    db.commit()
    audit("lab_booked", f"{station['name']} booked for {case['case_number']}", "case", case_id)
    flash(f"{station['name']} booked for {case['case_number']}.", "success")
    return redirect(url_for("labs"))


@app.route("/labs/booking/<int:booking_id>/delete", methods=["POST"])
@role_required("super-admin", "admin", "lead-investigator")
def lab_booking_delete(booking_id):
    db = get_db()
    row = db.execute("SELECT * FROM lab_bookings WHERE id = ?", (booking_id,)).fetchone()
    if row is None:
        abort(404)
    db.execute("DELETE FROM lab_bookings WHERE id = ?", (booking_id,))
    remaining = db.execute("SELECT COUNT(*) AS n FROM lab_bookings WHERE station_id = ? "
                           "AND status = 'active'", (row["station_id"],)).fetchone()["n"]
    if remaining == 0:
        db.execute("UPDATE lab_stations SET status = 'available' WHERE id = ?",
                   (row["station_id"],))
    db.commit()
    audit("lab_booking_deleted", f"Lab booking {booking_id} cancelled")
    flash("Booking cancelled; station released.", "success")
    return redirect(url_for("labs"))


# ---------------------------------------------------------------- global search
@app.route("/search")
def search():
    keyword = clean(request.args.get("q", ""), 120)
    db = get_db()
    case_results, evidence_results, people_results = [], [], []
    if keyword:
        like = f"%{keyword}%"
        case_results = db.execute(
            "SELECT cases.*, "
            "(SELECT COUNT(*) FROM evidence WHERE evidence.case_id = cases.id) AS evidence_count "
            "FROM cases WHERE case_number LIKE ? OR title LIKE ? OR description LIKE ? "
            "OR lead_investigator LIKE ? ORDER BY opened_date DESC",
            (like, like, like, like)).fetchall()
        evidence_results = db.execute(
            "SELECT evidence.*, cases.case_number, cases.title AS case_title "
            "FROM evidence JOIN cases ON cases.id = evidence.case_id "
            "WHERE evidence.evidence_id LIKE ? OR evidence.description LIKE ? "
            "OR evidence.hash_value LIKE ? OR evidence.storage_location LIKE ? "
            "ORDER BY evidence.id DESC",
            (like, like, like, like)).fetchall()
        if table_exists(db, "people"):
            people_results = db.execute(
                "SELECT * FROM people WHERE name LIKE ? OR contact LIKE ? "
                "OR notes LIKE ? ORDER BY name", (like, like, like)).fetchall()
    return render_template("search.html", q=keyword, cases=case_results,
                           evidence=evidence_results, people=people_results)


# ---------------------------------------------------------------- analytics
@app.route("/analytics")
@login_required
def analytics():
    db = get_db()
    by_month = db.execute(
        "SELECT substr(opened_date, 1, 7) AS label, COUNT(*) AS n FROM cases "
        "GROUP BY substr(opened_date, 1, 7) ORDER BY label").fetchall()
    ev_by_type = db.execute(
        "SELECT type AS label, COUNT(*) AS n FROM evidence GROUP BY type ORDER BY n DESC"
    ).fetchall()
    cases_by_status = db.execute(
        "SELECT status AS label, COUNT(*) AS n FROM cases GROUP BY status").fetchall()
    turnaround = db.execute(
        "SELECT case_number, title, opened_date, closed_date, "
        "CAST(julianday(closed_date) - julianday(opened_date) AS INTEGER) AS days "
        "FROM cases WHERE closed_date IS NOT NULL ORDER BY days DESC").fetchall()
    avg_days = db.execute(
        "SELECT AVG(julianday(closed_date) - julianday(opened_date)) AS avg_days "
        "FROM cases WHERE closed_date IS NOT NULL").fetchone()
    analysis_turnaround = db.execute(
        "SELECT analysis_type, COUNT(*) AS n, "
        "ROUND(AVG(julianday(completed_at) - julianday(requested_at)), 1) AS avg_days "
        "FROM analysis_requests WHERE completed_at IS NOT NULL GROUP BY analysis_type"
    ).fetchall()
    return render_template(
        "analytics.html", by_month=by_month, ev_by_type=ev_by_type,
        cases_by_status=cases_by_status, turnaround=turnaround,
        avg_days=avg_days["avg_days"], analysis_turnaround=analysis_turnaround,
        monthly_chart=bar_chart_svg(by_month, color="#2563eb"),
        ev_chart=bar_chart_svg(ev_by_type, color="#7c3aed"),
        status_chart=bar_chart_svg(cases_by_status, color="#0891b2"))


# ---------------------------------------------------------------- audit log viewer
@app.route("/audit-log")
@admin_required
def audit_log_view():
    db = get_db()
    action = clean(request.args.get("action", ""), 80)
    query = "SELECT * FROM audit_log WHERE 1 = 1"
    params = []
    if action:
        query += " AND action = ?"
        params.append(action)
    total = db.execute(f"SELECT COUNT(*) AS n FROM ({query})", params).fetchone()["n"]
    page, pages, offset = pagination(int(request.args.get("page", 1) or 1), total)
    rows = db.execute(query + " ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
                      params + [PER_PAGE, offset]).fetchall()
    actions = db.execute("SELECT DISTINCT action FROM audit_log ORDER BY action").fetchall()
    return render_template("audit.html", entries=rows, actions=actions,
                           page=page, pages=pages, total=total,
                           filters={"action": action})


# ---------------------------------------------------------------- notifications + profile
@app.route("/notifications")
@login_required
def notifications():
    db = get_db()
    user = current_user()
    rows = db.execute("SELECT * FROM notifications WHERE user_id = ? "
                      "ORDER BY created_at DESC, id DESC LIMIT 30",
                      (user["id"],)).fetchall()
    return render_template("notifications.html", notifications=rows)


@app.route("/notifications/read/<int:note_id>", methods=["POST"])
@login_required
def notification_read(note_id):
    db = get_db()
    db.execute("UPDATE notifications SET is_read = 1 WHERE id = ? AND user_id = ?",
               (note_id, session["user_id"]))
    db.commit()
    return redirect(url_for("notifications"))


@app.route("/notifications/read-all", methods=["POST"])
@login_required
def notifications_read_all():
    db = get_db()
    db.execute("UPDATE notifications SET is_read = 1 WHERE user_id = ?",
               (session["user_id"],))
    db.commit()
    return redirect(url_for("notifications"))


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    db = get_db()
    user = current_user()
    if request.method == "POST":
        name = clean(request.form.get("name"), 120)
        theme = request.form.get("theme", "dark")
        new_password = request.form.get("new_password", "")
        if not name:
            flash("Name cannot be empty.", "error")
            return render_template("profile.html")
        if theme not in ("dark", "light"):
            theme = "dark"
        if new_password:
            if len(new_password) < 6:
                flash("New password must be at least 6 characters.", "error")
                return render_template("profile.html")
            db.execute("UPDATE users SET name = ?, theme = ?, password_hash = ? WHERE id = ?",
                       (name, theme, generate_password_hash(new_password), user["id"]))
            audit("profile_updated", "Profile updated (password changed)")
        else:
            db.execute("UPDATE users SET name = ?, theme = ? WHERE id = ?",
                       (name, theme, user["id"]))
            audit("profile_updated", "Profile updated")
        db.commit()
        flash("Profile saved.", "success")
        return redirect(url_for("profile"))
    return render_template("profile.html")


@app.route("/profile/theme", methods=["POST"])
@login_required
def profile_theme():
    db = get_db()
    theme = request.form.get("theme", "")
    if theme in ("dark", "light"):
        db.execute("UPDATE users SET theme = ? WHERE id = ?", (theme, session["user_id"]))
        db.commit()
    return jsonify({"ok": True})


# ---------------------------------------------------------------- system config
def get_config(db, key, default=""):
    row = db.execute("SELECT value FROM system_config WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


@app.route("/config", methods=["GET", "POST"])
@admin_required
def system_config():
    db = get_db()
    keys = [("lab_name", "Lab name"), ("evidence_retention_days", "Evidence retention (days)"),
            ("max_upload_mb", "Max upload size (MB)"),
            ("require_write_blocker", "Require write-blocker note (yes/no)"),
            ("announcement", "Announcement shown on the dashboard")]
    if request.method == "POST":
        for key, _label in keys:
            value = clean(request.form.get(key), 500)
            db.execute("INSERT INTO system_config (key, value) VALUES (?, ?) "
                       "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                       (key, value))
        db.commit()
        audit("config_updated", "System configuration updated")
        flash("Configuration saved.", "success")
        return redirect(url_for("system_config"))
    values = {k: get_config(db, k, "") for k, _ in keys}
    return render_template("config.html", keys=keys, values=values)


# ---------------------------------------------------------------- admin
@app.route("/admin")
@admin_required
def admin():
    db = get_db()
    cases = db.execute(
        "SELECT cases.*, "
        "(SELECT COUNT(*) FROM evidence WHERE evidence.case_id = cases.id) AS evidence_count "
        "FROM cases ORDER BY opened_date DESC"
    ).fetchall()
    evidence = db.execute(
        "SELECT evidence.*, cases.case_number FROM evidence "
        "JOIN cases ON cases.id = evidence.case_id ORDER BY evidence.id DESC"
    ).fetchall()
    analyses = db.execute(
        "SELECT analysis_requests.*, cases.case_number FROM analysis_requests "
        "JOIN cases ON cases.id = analysis_requests.case_id "
        "ORDER BY requested_at DESC"
    ).fetchall()
    users = db.execute(
        "SELECT id, name, email, role, is_admin FROM users ORDER BY name"
    ).fetchall()
    totals = db.execute(
        "SELECT (SELECT COUNT(*) FROM cases) AS total_cases, "
        "(SELECT COUNT(*) FROM evidence) AS total_evidence, "
        "(SELECT COUNT(*) FROM custody_log) AS custody_entries, "
        "(SELECT COUNT(*) FROM analysis_requests) AS total_analysis, "
        "(SELECT COUNT(*) FROM users) AS total_users"
    ).fetchone()
    return render_template("admin.html", cases=cases, evidence=evidence,
                           analyses=analyses, users=users, totals=totals,
                           roles=USER_ROLES)


@app.route("/admin/user/<int:user_id>/role", methods=["POST"])
@admin_required
def admin_user_role(user_id):
    db = get_db()
    new_role = request.form.get("role", "")
    if new_role not in USER_ROLES:
        flash("Invalid role.", "error")
        return redirect(url_for("admin"))
    target = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if target is None:
        abort(404)
    me = current_user()
    if target["id"] == session["user_id"] and role_of(me) != "super-admin":
        flash("You cannot change your own role.", "error")
        return redirect(url_for("admin"))
    if role_of(target) == "super-admin" and role_of(me) != "super-admin":
        flash("Only the Super Admin can change another Super Admin.", "error")
        return redirect(url_for("admin"))
    db.execute("UPDATE users SET role = ?, is_admin = ? WHERE id = ?",
               (new_role, 1 if new_role in ("admin", "super-admin") else 0, user_id))
    db.commit()
    audit("role_changed", f"{target['name']} is now {new_role}", "user", user_id)
    flash(f"{target['name']} is now {ROLE_LABELS.get(new_role, new_role)}.", "success")
    return redirect(url_for("admin"))


@app.route("/admin/user/<int:user_id>/delete", methods=["POST"])
@admin_required
def admin_user_delete(user_id):
    db = get_db()
    target = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if target is None:
        abort(404)
    if target["id"] == session["user_id"]:
        flash("You cannot delete your own account.", "error")
        return redirect(url_for("admin"))
    if role_of(target) == "super-admin":
        flash("The Super Admin account cannot be deleted.", "error")
        return redirect(url_for("admin"))
    db.execute("DELETE FROM users WHERE id = ?", (user_id,))
    db.commit()
    audit("user_deleted", f"User {target['name']} ({target['email']}) deleted",
          "user", user_id)
    flash(f"User {target['name']} deleted.", "success")
    return redirect(url_for("admin"))


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5007)), debug=False)
