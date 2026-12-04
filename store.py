"""Tiny SQLite store for orders. One row per full-audit order."""
import os
import secrets
import sqlite3
import time
from contextlib import closing

DB_PATH = os.environ.get("DOMAINGUARD_DB", os.path.join(os.path.dirname(os.path.abspath(__file__)), "domainguard.db"))
COLUMNS = {"status", "verified_at", "paid_at", "checkout_ref", "findings", "report_file", "error", "attempts", "emailed_at"}

# status flow: awaiting_verification -> awaiting_payment -> paid -> running -> complete | failed


def _conn():
    c = sqlite3.connect(DB_PATH, timeout=10)
    c.row_factory = sqlite3.Row
    return c


def init():
    with closing(_conn()) as c, c:
        c.execute("""CREATE TABLE IF NOT EXISTS orders (
            id TEXT PRIMARY KEY, created_at REAL, email TEXT, domain TEXT, status TEXT,
            verify_token TEXT, verified_at REAL, paid_at REAL, checkout_ref TEXT,
            findings TEXT, report_file TEXT, error TEXT)""")
        c.execute("CREATE TABLE IF NOT EXISTS flags (key TEXT PRIMARY KEY, value TEXT)")
        c.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, created_at REAL)")
        for col in ("attempts INTEGER DEFAULT 0", "emailed_at REAL", "user_id INTEGER"):
            try:
                c.execute(f"ALTER TABLE orders ADD COLUMN {col}")
            except sqlite3.OperationalError:
                pass  # column already exists


def create_order(email, domain, user_id=None):
    oid = secrets.token_urlsafe(16)
    with closing(_conn()) as c, c:
        c.execute("INSERT INTO orders (id, created_at, email, domain, status, verify_token, user_id) VALUES (?,?,?,?,?,?,?)",
                  (oid, time.time(), email, domain, "awaiting_verification", secrets.token_hex(12), user_id))
    return get(oid)


def get(order_id):
    with closing(_conn()) as c:
        row = c.execute("SELECT * FROM orders WHERE id=?", (order_id,)).fetchone()
    return dict(row) if row else None


def update(order_id, **fields):
    bad = set(fields) - COLUMNS
    if bad:
        raise ValueError(f"unknown columns: {bad}")
    sets = ", ".join(f"{k}=?" for k in fields)
    with closing(_conn()) as c, c:
        c.execute(f"UPDATE orders SET {sets} WHERE id=?", (*fields.values(), order_id))


def claim_for_run(order_id):
    """Atomically move paid -> running so a report is never built twice."""
    with closing(_conn()) as c, c:
        cur = c.execute("UPDATE orders SET status='running', attempts=COALESCE(attempts,0)+1 WHERE id=? AND status='paid'", (order_id,))
        return cur.rowcount == 1


def reset_running():
    with closing(_conn()) as c, c:
        c.execute("UPDATE orders SET status='paid' WHERE status='running'")


def pending_runs():
    with closing(_conn()) as c:
        return [r["id"] for r in c.execute("SELECT id FROM orders WHERE status='paid'")]


def get_flag(key):
    with closing(_conn()) as c:
        row = c.execute("SELECT value FROM flags WHERE key=?", (key,)).fetchone()
    return row["value"] if row else None


def set_flag(key, value):
    with closing(_conn()) as c, c:
        c.execute("INSERT INTO flags (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))


def clear_flag(key):
    with closing(_conn()) as c, c:
        c.execute("DELETE FROM flags WHERE key=?", (key,))


def retryable(max_age_seconds):
    """Paid orders that failed recently enough to keep retrying."""
    cutoff = time.time() - max_age_seconds
    with closing(_conn()) as c:
        return [r["id"] for r in c.execute(
            "SELECT id FROM orders WHERE status='failed' AND paid_at IS NOT NULL AND paid_at > ?", (cutoff,))]


def counts():
    with closing(_conn()) as c:
        return {r["status"]: r["n"] for r in c.execute("SELECT status, COUNT(*) AS n FROM orders GROUP BY status")}


def recent_failures(limit=5):
    with closing(_conn()) as c:
        return [dict(r) for r in c.execute(
            "SELECT id, domain, error, attempts FROM orders WHERE status='failed' ORDER BY paid_at DESC LIMIT ?", (limit,))]


def create_user(email, password_hash):
    """Returns the new user's id, or None if that email already has an account."""
    try:
        with closing(_conn()) as c, c:
            return c.execute("INSERT INTO users (email, password_hash, created_at) VALUES (?,?,?)",
                             (email.lower(), password_hash, time.time())).lastrowid
    except sqlite3.IntegrityError:
        return None


def get_user(user_id):
    with closing(_conn()) as c:
        row = c.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    return dict(row) if row else None


def get_user_by_email(email):
    with closing(_conn()) as c:
        row = c.execute("SELECT * FROM users WHERE email=?", (email.lower(),)).fetchone()
    return dict(row) if row else None


def set_password_hash(user_id, password_hash):
    with closing(_conn()) as c, c:
        c.execute("UPDATE users SET password_hash=? WHERE id=?", (password_hash, user_id))


def orders_for_user(user_id):
    with closing(_conn()) as c:
        return [dict(r) for r in c.execute("SELECT * FROM orders WHERE user_id=? ORDER BY created_at DESC", (user_id,))]


def count_users():
    with closing(_conn()) as c:
        return c.execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"]
