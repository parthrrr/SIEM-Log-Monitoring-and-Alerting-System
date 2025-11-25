import os
import sqlite3
import re
import json
from datetime import datetime, timedelta
from flask import (
    Flask, render_template, request, redirect, url_for,
    flash, session, g, jsonify
)
from werkzeug.security import generate_password_hash, check_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE = os.path.join(BASE_DIR, "users.db")

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET", "dev-secret-please-change")

# ---------- DB helpers ----------
def get_db():
    if "db" not in g:
        conn = sqlite3.connect(DATABASE, detect_types=sqlite3.PARSE_DECLTYPES)
        conn.row_factory = sqlite3.Row
        g.db = conn
    return g.db

def close_db(e=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()

def init_db():
    db = sqlite3.connect(DATABASE)
    cur = db.cursor()
    # Users table
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        )
        """
    )
    # Logs table
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TIMESTAMP NOT NULL,
            source TEXT,
            host TEXT,
            ip TEXT,
            user TEXT,
            log_type TEXT,
            message TEXT
        )
        """
    )
    # Alerts table
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TIMESTAMP NOT NULL,
            severity TEXT,
            title TEXT,
            description TEXT,
            related_log_ids TEXT
        )
        """
    )
    db.commit()
    db.close()

# initialize DB on startup (Flask 3.x safe)
with app.app_context():
    init_db()

@app.teardown_appcontext
def teardown_db(exc):
    close_db(exc)

# ---------- auth helpers ----------
def login_user(user_row):
    session.clear()
    session["user_id"] = user_row["id"]
    session["username"] = user_row["username"]

def logout_user():
    session.clear()

def current_user():
    uid = session.get("user_id")
    if uid is None:
        return None
    db = get_db()
    return db.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()

def login_required(func):
    from functools import wraps
    @wraps(func)
    def wrapper(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("login"))
        return func(*args, **kwargs)
    return wrapper

# ---------- Simple alerting engine ----------
SQLI_REGEX = re.compile(r"(\b(union|select|where|drop|insert|update)\b|(--|;))", re.IGNORECASE)

def create_alert(severity, title, description, related_ids=None):
    db = get_db()
    ts = datetime.utcnow()
    rel = json.dumps(related_ids or [])
    db.execute(
        "INSERT INTO alerts (ts, severity, title, description, related_log_ids) VALUES (?, ?, ?, ?, ?)",
        (ts, severity, title, description, rel)
    )
    db.commit()

def check_alerting_rules(new_log_id, log_row):
    """
    Basic rules:
    1) Signature rule: If message looks like SQLi -> HIGH
    2) Threshold rule: >10 failed logins from same ip in 5 mins -> CRITICAL
    3) Correlation: port scan then failed SSH from same IP within 10 mins -> HIGH
    """
    db = get_db()
    message = (log_row["message"] or "").lower()
    ip = log_row["ip"]
    host = log_row["host"]
    log_type = log_row["log_type"] or ""

    # 1) signature: SQLi pattern in web logs
    if log_type.lower() in ("web", "http", "apache", "nginx") and SQLI_REGEX.search(message):
        create_alert(
            "High",
            "SQL Injection Signature Detected",
            f"Potential SQL injection in log id {new_log_id} from host {host} ip {ip}.",
            related_ids=[new_log_id]
        )

    # 2) threshold: failed login bruteforce
    if "failed login" in message or "authentication failure" in message or "invalid password" in message:
        window_start = datetime.utcnow() - timedelta(minutes=5)
        rows = db.execute(
            "SELECT id FROM logs WHERE ip = ? AND ts >= ? AND (message LIKE ? OR message LIKE ?)",
            (ip, window_start, "%failed login%", "%authentication failure%")
        ).fetchall()
        count = len(rows)
        if count >= 10:
            related = [r["id"] for r in rows]
            create_alert(
                "Critical",
                "Brute Force / Repeated Failed Logins",
                f"{count} failed login attempts detected from IP {ip} in the last 5 minutes.",
                related_ids=related
            )

    # 3) correlation: port scan then failed ssh
    if "port scan" in message or "scan detected" in message:
        # just store the log; correlation happens when SSH fails occur
        return

    if ("ssh" in message or "sshd" in message) and ("failed" in message or "authentication failure" in message):
        window_start = datetime.utcnow() - timedelta(minutes=10)
        scans = db.execute(
            "SELECT id FROM logs WHERE ip = ? AND ts >= ? AND (message LIKE ? OR message LIKE ?)",
            (ip, window_start, "%port scan%", "%scan detected%")
        ).fetchall()
        if scans:
            related = [r["id"] for r in scans] + [new_log_id]
            create_alert(
                "High",
                "Port Scan followed by Failed SSH",
                f"Port scan observed and then failed SSH attempts from IP {ip}. Possible targeted attack.",
                related_ids=related
            )

# ---------- routes ----------
@app.route("/")
def index():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))

# login/register
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if user and check_password_hash(user["password"], password):
            login_user(user)
            flash("Signed in.", "success")
            return redirect(url_for("dashboard"))
        flash("Invalid credentials.", "danger")
        return redirect(url_for("login"))
    return render_template("login.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")
        if not username or not password:
            flash("Username/password are required.", "warning")
            return redirect(url_for("register"))
        if password != confirm:
            flash("Passwords do not match.", "warning")
            return redirect(url_for("register"))
        db = get_db()
        try:
            db.execute(
                "INSERT INTO users (full_name, username, password) VALUES (?, ?, ?)",
                (full_name or None, username, generate_password_hash(password))
            )
            db.commit()
        except sqlite3.IntegrityError:
            flash("Username taken.", "danger")
            return redirect(url_for("register"))
        flash("Account created.", "success")
        return redirect(url_for("login"))
    return render_template("register.html")

@app.route("/logout")
def logout():
    logout_user()
    return redirect(url_for("login"))

@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    logs_count = db.execute("SELECT COUNT(*) AS c FROM logs").fetchone()["c"]
    alerts_count = db.execute("SELECT COUNT(*) AS c FROM alerts").fetchone()["c"]
    recent_alerts = db.execute("SELECT * FROM alerts ORDER BY ts DESC LIMIT 5").fetchall()
    # you can use logs_count, alerts_count, recent_alerts in dashboard.html if you want
    return render_template("dashboard.html",
                           logs_count=logs_count,
                           alerts_count=alerts_count,
                           recent_alerts=recent_alerts)

@app.route("/logs")
@login_required
def logs_page():
    # if you just show static theory page, this is fine:
    return render_template("logs.html")
    # if later you want real DB logs, you can do:
    # db = get_db()
    # rows = db.execute("SELECT * FROM logs ORDER BY ts DESC LIMIT 500").fetchall()
    # return render_template("logs.html", logs=rows)

@app.route("/alerts")
@login_required
def alerts_page():
    db = get_db()
    rows = db.execute("SELECT * FROM alerts ORDER BY ts DESC").fetchall()
    parsed = [dict(r) for r in rows]
    return render_template("alerts.html", alerts=parsed)

# --------- API to ingest logs and trigger alerts (optional but useful) ---------
@app.route("/api/logs", methods=["POST"])
def api_ingest_log():
    payload = request.get_json(force=True, silent=True)
    if not payload:
        return jsonify({"error": "invalid json"}), 400

    ts = datetime.utcnow()
    source = payload.get("source")
    host = payload.get("host")
    ip = payload.get("ip")
    user = payload.get("user")
    log_type = payload.get("log_type")
    message = payload.get("message")

    db = get_db()
    cur = db.execute(
        "INSERT INTO logs (ts, source, host, ip, user, log_type, message) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (ts, source, host, ip, user, log_type, message)
    )
    db.commit()
    new_id = cur.lastrowid
    log_row = db.execute("SELECT * FROM logs WHERE id = ?", (new_id,)).fetchone()
    check_alerting_rules(new_id, log_row)

    return jsonify({"status": "ok", "id": new_id}), 201

# helper to clear alerts during testing
@app.route("/admin/clear_alerts")
@login_required
def clear_alerts():
    db = get_db()
    db.execute("DELETE FROM alerts")
    db.commit()
    flash("All alerts cleared.", "info")
    return redirect(url_for("alerts_page"))

# ---------- run ----------
if __name__ == "__main__":
    app.run(debug=True)
