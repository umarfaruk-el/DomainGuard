"""
DomainGuard — self-service site.

    python app.py        then open http://localhost:5000

Flow: free quick check -> prove ownership (DNS record or file) -> pay -> automatic PDF report.
Payments run in TEST MODE (fake checkout) until a real provider is connected.
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
import requests as http_requests
from datetime import datetime, timedelta, timezone
from functools import wraps
from urllib.parse import urlparse

from flask import Flask, Response, abort, g, jsonify, redirect, render_template, request, send_from_directory, session, url_for
from itsdangerous import BadData, URLSafeTimedSerializer
from werkzeug.security import check_password_hash, generate_password_hash

import alerts
import mailer
import netguard
import scanner
import store
from report_generator import (PROVIDERS, ReportWriterUnavailable, _markdown_to_pdf,
                              generate_report_markdown, get_configured_providers)

BASE = os.path.dirname(os.path.abspath(__file__))
REPORTS_DIR = os.environ.get("REPORTS_DIR", os.path.join(BASE, "reports"))
os.makedirs(REPORTS_DIR, exist_ok=True)

PAYMENTS_MODE = os.environ.get("PAYMENTS_MODE", "dev")  # "dev" or "creem"
CREEM_API_KEY = os.environ.get("CREEM_API_KEY", "")
CREEM_PRODUCT_ID = os.environ.get("CREEM_PRODUCT_ID", "prod_7f8Zb9rD044UOBSvxWm6Qu")
CREEM_WEBHOOK_SECRET = os.environ.get("CREEM_WEBHOOK_SECRET", "")
IS_PROD = os.environ.get("DOMAINGUARD_ENV") == "production"
PRICE = os.environ.get("PRICE_DISPLAY", "$4.99")
CONTACT_ENV = os.environ.get("DOMAINGUARD_CONTACT", "uf2317296@gmail.com")  # default; can be changed on /admin/settings
GOVERNING_LAW = os.environ.get("GOVERNING_LAW", "Nigeria")
ADMIN_KEY = os.environ.get("ADMIN_KEY", "")
SITE_URL = os.environ.get("SITE_URL", "http://localhost:5000").rstrip("/")
RETRY_EVERY = int(os.environ.get("RETRY_EVERY_SECONDS", "300"))
RETRY_MAX_AGE = 30 * 24 * 3600  # all sales are final, so keep retrying a paid order for a month
if IS_PROD and PAYMENTS_MODE == "dev":
    raise RuntimeError("Refusing to start: test-mode payments are enabled in production.")

EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,200}\.[^@\s]{2,}$")

app = Flask(__name__)
store.init()


def _signing_key():
    """Signs login cookies. Use SECRET_KEY if set, otherwise a random key created once and kept in the database."""
    key = os.environ.get("SECRET_KEY") or store.get_flag("secret_key")
    if not key:
        key = secrets.token_hex(32)
        store.set_flag("secret_key", key)
    return key


app.secret_key = _signing_key()
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_SECURE=IS_PROD, PERMANENT_SESSION_LIFETIME=timedelta(days=30))


def get_contact():
    return store.get_flag("setting_contact") or CONTACT_ENV


def apply_contact():
    netguard.USER_AGENT = f"DomainGuard/1.0 (passive security check; contact: {get_contact() or 'contact-not-set'})"


def _when(ts):
    t = datetime.fromtimestamp(float(ts), timezone.utc)
    wat = t.astimezone(timezone(timedelta(hours=1)))
    return f"{t:%d %b %Y, %H:%M} UTC ({wat:%H:%M} WAT)"


apply_contact()


@app.context_processor
def inject_globals():
    return {"price": PRICE, "contact": get_contact(), "governing_law": GOVERNING_LAW,
            "current_user": current_user(), "csrf_token": csrf_token}


@app.after_request
def secure_headers(resp):
    # The site practises what it audits.
    resp.headers.setdefault("Content-Security-Policy",
        "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    resp.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if request.is_secure or IS_PROD:
        resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    if request.path.startswith(("/order", "/checkout", "/admin", "/account", "/login", "/signup", "/forgot", "/reset")):
        resp.headers["Cache-Control"] = "no-store"
    return resp


# ---- abuse limits ------------------------------------------------------------
_hits, _lock = {}, threading.Lock()


def rate_ok(key, limit, window=3600):
    now = time.time()
    with _lock:
        recent = [t for t in _hits.get(key, []) if now - t < window]
        if len(recent) >= limit:
            _hits[key] = recent
            return False
        recent.append(now)
        _hits[key] = recent
        if len(_hits) > 5000:
            _hits.clear()
        return True


def too_many():
    return render_template("error.html", title="Slow down a little",
                           message="That's a lot of requests in the last hour. Please try again later."), 429


# ---- pages ---------------------------------------------------------------------
def report_writer_down():
    return store.get_flag("report_writer_down") is not None


@app.get("/")
def index():
    return render_template("index.html")


@app.post("/order")
def order_create():
    raw, email = request.form.get("domain", ""), request.form.get("email", "").strip()
    try:
        domain = netguard.normalize_domain(raw)
    except ValueError as e:
        return render_template("index.html", error=str(e), domain=raw[:100], email=email[:120]), 400
    if not EMAIL_RE.match(email) or len(email) > 254:
        return render_template("index.html", error="That email address doesn't look right.", domain=domain, email=email[:120]), 400
    if not rate_ok(f"order:{request.remote_addr}", 10):
        return too_many()
    u = current_user()
    o = store.create_order(email, domain, user_id=u["id"] if u else None)
    return redirect(url_for("order_page", order_id=o["id"]))


def _order_or_404(order_id):
    o = store.get(order_id)
    if not o:
        abort(404)
    return o


@app.get("/order/<order_id>")
def order_page(order_id):
    o = _order_or_404(order_id)
    summary = None
    if o["status"] == "complete" and o["findings"]:
        f = json.loads(o["findings"])
        summary = {"score": f.get("score"), "band": f.get("band", "grey"), "issues": len(f.get("issues", []))}
    handoff = (
        f"Hi, I'm having a security check run on {o['domain']} with DomainGuard. To confirm that I own the site, "
        "please do ONE of these:\n\n"
        f"Option 1 (DNS): add a TXT record\n  Name: _domainguard.{o['domain']}   (if your DNS panel adds the domain for you, use just: _domainguard)\n"
        f"  Value: {netguard.VERIFY_PREFIX}{o['verify_token']}\n\n"
        f"Option 2 (file): publish a plain text file at\n  https://{o['domain']}/.well-known/domainguard-verify.txt\n"
        f"  containing exactly: {o['verify_token']}\n\n"
        "Please tell me when it's done. Thank you!")
    return render_template("order.html", o=o, summary=summary, handoff=handoff, msg=request.args.get("msg"), email_on=mailer.configured(),
                           dns_name=f"_domainguard.{o['domain']}",
                           dns_value=f"{netguard.VERIFY_PREFIX}{o['verify_token']}",
                           file_url=f"https://{o['domain']}/.well-known/domainguard-verify.txt")


@app.get("/order/<order_id>/status.json")
def order_status(order_id):
    return jsonify(status=_order_or_404(order_id)["status"])


@app.post("/order/<order_id>/verify")
def order_verify(order_id):
    o = _order_or_404(order_id)
    if o["status"] == "awaiting_verification":
        if not rate_ok(f"verify:{order_id}", 30):
            return too_many()
        ok, _how = netguard.verify_ownership(o["domain"], o["verify_token"])
        if not ok:
            return redirect(url_for("order_page", order_id=order_id, msg="notfound"))
        store.update(order_id, status="awaiting_payment", verified_at=time.time())
    return redirect(url_for("order_page", order_id=order_id))


@app.get("/order/<order_id>/pay")
def order_pay(order_id):
    o = _order_or_404(order_id)
    if o["status"] != "awaiting_payment":
        return redirect(url_for("order_page", order_id=order_id))

    if PAYMENTS_MODE == "dev":
        return redirect(url_for("checkout_dev", order_id=order_id))

    # --- Creem Checkout ---
    if not CREEM_API_KEY:
        abort(503)

    success_url = f"{SITE_URL}/order/{order_id}?paid=1"
    payload = {
        "product_id": CREEM_PRODUCT_ID,
        "request_id": order_id,
        "success_url": success_url,
        "metadata": {
            "domain": o["domain"],
            "email": o["email"],
            "order_id": order_id
        }
    }

    headers = {
        "x-api-key": CREEM_API_KEY,
        "Content-Type": "application/json"
    }

    # Automatically use test or live endpoint
    base = "https://test-api.creem.io" if CREEM_API_KEY.startswith("creem_test") or "test" in CREEM_API_KEY.lower() else "https://api.creem.io"

    try:
        resp = http_requests.post(f"{base}/v1/checkouts", json=payload, headers=headers, timeout=15)
        resp.raise_for_status()
        data = resp.json()
        checkout_url = data.get("checkout_url") or data.get("url")
        if not checkout_url:
            app.logger.error("Creem missing checkout_url: %s", data)
            abort(503)
        return redirect(checkout_url)
    except Exception as e:
        app.logger.exception("Creem checkout failed for %s", order_id)
        abort(503)


@app.get("/checkout/<order_id>")
def checkout_dev(order_id):
    if PAYMENTS_MODE != "dev":
        abort(404)
    return render_template("checkout_dev.html", o=_order_or_404(order_id))


@app.post("/dev/pay/<order_id>")
def dev_pay(order_id):
    if PAYMENTS_MODE != "dev":
        abort(404)
    o = _order_or_404(order_id)
    if o["status"] == "awaiting_payment":
        store.update(order_id, status="paid", paid_at=time.time(), checkout_ref="dev")
        start_job(order_id)
    return redirect(url_for("order_page", order_id=order_id))

@app.post("/dev/pay/<order_id>")
def dev_pay(order_id):
    if PAYMENTS_MODE != "dev":
        abort(404)
    o = _order_or_404(order_id)
    if o["status"] == "awaiting_payment":
        store.update(order_id, status="paid", paid_at=time.time(), checkout_ref="dev")
        start_job(order_id)
    return redirect(url_for("order_page", order_id=order_id))


@app.post("/webhook/creem")
def creem_webhook():
    """Receive payment confirmation from Creem."""
    try:
        event = request.get_json(force=True)
    except Exception:
        return "bad request", 400

    event_type = event.get("eventType") or event.get("type")
    if event_type != "checkout.completed":
        return "ignored", 200

    obj = event.get("object") or {}
    request_id = obj.get("request_id") or (obj.get("metadata") or {}).get("order_id")

    if not request_id:
        app.logger.warning("Creem webhook without request_id")
        return "ok", 200

    o = store.get(request_id)
    if not o:
        app.logger.warning("Creem webhook unknown order %s", request_id)
        return "ok", 200

    if o["status"] in ("paid", "running", "complete"):
        return "already processed", 200

    # Mark paid and start generating the report
    store.update(request_id, status="paid", paid_at=time.time(),
                 checkout_ref=obj.get("id"))
    start_job(request_id)

    return "ok", 200

@app.post("/order/<order_id>/retry")
def order_retry(order_id):
    o = _order_or_404(order_id)
    if o["status"] == "failed" and o["paid_at"] and rate_ok(f"retry:{order_id}", 5):
        store.update(order_id, status="paid", error=None)
        start_job(order_id)
    return redirect(url_for("order_page", order_id=order_id))


@app.get("/order/<order_id>/report.pdf")
def order_report(order_id):
    o = _order_or_404(order_id)
    if o["status"] != "complete" or not o["report_file"]:
        abort(404)
    return send_from_directory(REPORTS_DIR, o["report_file"], as_attachment=True,
                               download_name=f"domainguard-{o['domain']}.pdf")


@app.get("/terms")
def terms():
    return render_template("terms.html")


@app.get("/privacy")
def privacy():
    labels = [PROVIDERS[p]["label"] for p in get_configured_providers()]
    return render_template("privacy.html", ai_providers=labels or ["the AI provider configured for this site"])


@app.get("/refunds")
def refunds():
    return render_template("refunds.html")


def _admin_ok():
    """With ADMIN_KEY set, the key is required. Without one, only your own computer is allowed, and never in production."""
    if ADMIN_KEY:
        return hmac.compare_digest(request.values.get("key", "").encode(), ADMIN_KEY.encode())
    return (not IS_PROD) and request.remote_addr in ("127.0.0.1", "::1")


@app.get("/admin/status")
def admin_status():
    if not _admin_ok():
        abort(404)
    counts = store.counts()
    lines = ["DomainGuard status", "",
             "Report writing: " + ("PROBLEM, retrying automatically" if report_writer_down() else "ok"),
             "AI providers configured: " + (", ".join(PROVIDERS[p]["label"] for p in get_configured_providers()) or "none"),
             "Email sending: " + ("set up" if mailer.configured() else "NOT set up (customers are not emailed)"),
             "Support email: " + (get_contact() or "NOT set (enter it on /admin/settings)"),
             f"Accounts: {store.count_users()}",
             "Orders: " + (", ".join(f"{k}={v}" for k, v in sorted(counts.items())) or "none yet"),
             "", "Recent failed orders:"]
    for f in store.recent_failures():
        lines.append(f"- {f['domain']} (order {f['id'][:6]}, attempts {f['attempts'] or 0}): {(f['error'] or '')[:140]}")
    return Response("\n".join(lines), mimetype="text/plain")


@app.get("/admin/settings")
def admin_settings():
    if not _admin_ok():
        abort(404)
    return render_template("admin_settings.html", contact_value=get_contact(), saved=request.args.get("saved"),
                           error=request.args.get("error"), key=request.args.get("key", ""))


@app.post("/admin/settings")
def admin_settings_save():
    if not _admin_ok():
        abort(404)
    origin = request.headers.get("Origin")
    if origin and urlparse(origin).netloc != request.host:
        abort(403)
    email = request.form.get("contact", "").strip()
    params = {"key": request.values.get("key")} if request.values.get("key") else {}
    if email and not EMAIL_RE.match(email):
        return redirect(url_for("admin_settings", error=1, **params))
    if email:
        store.set_flag("setting_contact", email)
    else:
        store.clear_flag("setting_contact")
    apply_contact()
    return redirect(url_for("admin_settings", saved=1, **params))


# ---- accounts (optional: nobody has to sign up to run a check or buy an audit) -------------
PASSWORD_MIN = 8
COMMON_PASSWORDS = {"password", "password1", "12345678", "123456789", "qwertyuiop", "iloveyou",
                    "11111111", "abcd1234", "letmein123", "qwerty123"}
DUMMY_HASH = generate_password_hash("not-a-real-password")  # keeps login timing similar for unknown emails
RESET_MAX_AGE = 3600
STATUS_LABELS = {
    "awaiting_verification": "Waiting for ownership proof", "awaiting_payment": "Ready to pay",
    "paid": "Writing your report", "running": "Writing your report",
    "complete": "Report ready", "failed": "Retrying automatically",
}


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(24)
    return session["csrf"]


def csrf_protected(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        sent, expected = request.form.get("_csrf", ""), session.get("csrf", "")
        if not expected or not hmac.compare_digest(sent.encode(), expected.encode()):
            abort(400)
        return view(*args, **kwargs)
    return wrapper


def current_user():
    uid = session.get("uid")
    if not uid:
        return None
    if not hasattr(g, "user"):
        g.user = store.get_user(uid)
    return g.user


def _login(user_id):
    session.clear()  # a fresh session on every sign-in
    session["uid"] = user_id
    session.permanent = True
    csrf_token()
    g.pop("user", None)


def _password_problem(pw):
    if len(pw) < PASSWORD_MIN:
        return f"Use at least {PASSWORD_MIN} characters."
    if len(pw) > 128:
        return "That password is too long (128 characters at most)."
    if pw.lower() in COMMON_PASSWORDS:
        return "That password is too common. Pick something harder to guess."
    return None


def _reset_serializer():
    return URLSafeTimedSerializer(app.secret_key, salt="domainguard-password-reset")


def _pw_fingerprint(user):
    return hashlib.sha256(user["password_hash"].encode()).hexdigest()[:16]


def _user_from_reset_token(token):
    try:
        data = _reset_serializer().loads(token, max_age=RESET_MAX_AGE)
        user = store.get_user(int(data["u"]))
    except (BadData, KeyError, TypeError, ValueError):
        return None
    return user if user and data.get("p") == _pw_fingerprint(user) else None  # changes once the password changes


@app.get("/signup")
def signup():
    if current_user():
        return redirect(url_for("account"))
    return render_template("signup.html")


@app.post("/signup")
@csrf_protected
def signup_post():
    email, pw = request.form.get("email", "").strip().lower(), request.form.get("password", "")
    if not rate_ok(f"signup:{request.remote_addr}", 10):
        return too_many()
    if not EMAIL_RE.match(email) or len(email) > 254:
        return render_template("signup.html", error="That email address doesn't look right.", email=email[:100]), 400
    problem = _password_problem(pw)
    if problem:
        return render_template("signup.html", error=problem, email=email), 400
    uid = store.create_user(email, generate_password_hash(pw))
    if uid is None:
        return render_template("signup.html", error="An account with that email already exists. Try signing in.", email=email), 409
    _login(uid)
    return redirect(url_for("account"))


@app.get("/login")
def login():
    if current_user():
        return redirect(url_for("account"))
    return render_template("login.html")


@app.post("/login")
@csrf_protected
def login_post():
    email, pw = request.form.get("email", "").strip().lower(), request.form.get("password", "")
    if not (rate_ok(f"login:{request.remote_addr}", 20) and rate_ok(f"loginmail:{email[:100]}", 10)):
        return too_many()
    user = store.get_user_by_email(email)
    good = check_password_hash(user["password_hash"] if user else DUMMY_HASH, pw) and user is not None
    if not good:
        return render_template("login.html", error="The email or password is wrong.", email=email[:100]), 401
    _login(user["id"])
    return redirect(url_for("account"))


@app.post("/logout")
@csrf_protected
def logout():
    session.clear()
    return redirect(url_for("index"))


@app.get("/account")
def account():
    u = current_user()
    if not u:
        return redirect(url_for("login"))
    rows = [{"id": o["id"], "domain": o["domain"], "status": STATUS_LABELS.get(o["status"], o["status"]),
             "when": datetime.fromtimestamp(o["created_at"], timezone.utc).strftime("%d %b %Y")}
            for o in store.orders_for_user(u["id"])]
    return render_template("account.html", orders=rows)


@app.get("/forgot")
def forgot():
    return render_template("forgot.html", email_on=mailer.configured(), sent=False)


@app.post("/forgot")
@csrf_protected
def forgot_post():
    email = request.form.get("email", "").strip().lower()
    if not rate_ok(f"forgot:{request.remote_addr}", 10):
        return too_many()
    if mailer.configured():
        user = store.get_user_by_email(email)
        if user:
            token = _reset_serializer().dumps({"u": user["id"], "p": _pw_fingerprint(user)})
            body = (f"Someone asked to reset the password for your DomainGuard account.\n\n"
                    f"Choose a new password here (the link works for one hour):\n{SITE_URL}/reset/{token}\n\n"
                    "If this wasn't you, ignore this email. Your password stays the same.\n")
            threading.Thread(target=mailer.send, args=(user["email"], "Reset your DomainGuard password", body),
                             kwargs={"reply_to": get_contact() or None}, daemon=True).start()
    return render_template("forgot.html", email_on=mailer.configured(), sent=True)  # same answer whether or not the account exists


@app.get("/reset/<token>")
def reset(token):
    if not _user_from_reset_token(token):
        return render_template("error.html", title="This link has expired",
                               message="Reset links work once and for one hour. Ask for a new one from the sign-in page."), 400
    return render_template("reset.html", token=token)


@app.post("/reset/<token>")
@csrf_protected
def reset_post(token):
    user = _user_from_reset_token(token)
    if not user:
        return render_template("error.html", title="This link has expired",
                               message="Reset links work once and for one hour. Ask for a new one from the sign-in page."), 400
    pw = request.form.get("password", "")
    problem = _password_problem(pw)
    if problem:
        return render_template("reset.html", token=token, error=problem), 400
    store.set_password_hash(user["id"], generate_password_hash(pw))
    _login(user["id"])
    return redirect(url_for("account"))


@app.errorhandler(400)
def bad_request(_e):
    return render_template("error.html", title="That didn't work",
                           message="Your session may have expired. Go back, refresh the page and try again."), 400


@app.errorhandler(404)
def not_found(_e):
    return render_template("error.html", title="Page not found",
                           message="That page doesn't exist, or the link is wrong."), 404


@app.errorhandler(503)
def unavailable(_e):
    return render_template("error.html", title="Checkout isn't available yet",
                           message="Payments aren't switched on for this site yet."), 503


# ---- report job ------------------------------------------------------------------
def _score_line(findings):
    score = findings.get("score")
    return f"Security score: {score}%" if score is not None else "Security score: we couldn't reach your site to check it"


def email_report(o, pdf_path, findings):
    """Email the finished report to the customer. Never raises: a mail problem must not undo a finished order."""
    try:
        if o.get("emailed_at"):
            return
        contact = get_contact()
        body = (f"Your DomainGuard audit for {o['domain']} is ready.\n\n"
                f"{_score_line(findings)}    Findings: {len(findings.get('issues', []))}\n\n"
                f"Your report page: {SITE_URL}/order/{o['id']}\n"
                "The PDF is attached to this email.\n\n"
                "Keep the link private: anyone who has it can read your report.\n"
                + (f"\nQuestions? Reply to this email or write to {contact}.\n" if contact else ""))
        if mailer.send(o["email"], f"Your DomainGuard report for {o['domain']}", body, attachment=pdf_path,
                       attachment_name=f"domainguard-{o['domain']}.pdf", reply_to=contact or None):
            store.update(o["id"], emailed_at=time.time())
    except Exception:
        app.logger.exception("report email failed for %s", o.get("id"))


def run_order(order_id):
    if not store.claim_for_run(order_id):
        return
    try:
        o = store.get(order_id)
        if not o["verified_at"]:  # paying never replaces proving ownership
            raise PermissionError("order has not been ownership-verified")
        if o["findings"]:  # a retry: the scan is already saved, only the report writing needs redoing
            findings = json.loads(o["findings"])
        else:
            findings = scanner.run_full(o["domain"])
            store.update(order_id, findings=json.dumps(findings))
        markdown = generate_report_markdown(findings)
        fname = f"{order_id}.pdf"
        path = os.path.join(REPORTS_DIR, fname)
        _markdown_to_pdf(markdown, path, o["domain"], None, findings=findings)
        store.update(order_id, status="complete", report_file=fname, error=None)
        email_report(store.get(order_id), path, findings)
        since = store.get_flag("report_writer_down")
        if since is not None:
            store.clear_flag("report_writer_down")
            alerts.notify("Report writing is working again",
                          f"Problem began: {_when(since)}\nFixed: {_when(time.time())}\n"
                          f"Paid orders still waiting to be re-run: {len(store.retryable(RETRY_MAX_AGE))} (being retried now).\n"
                          "Receipts for any credit purchase come from your AI provider's own billing emails.")
    except ReportWriterUnavailable as e:
        # Almost always out of credit or a bad key. The order is kept and retried; the owner is told once.
        app.logger.error("report writer unavailable for %s: %s", order_id, e)
        store.update(order_id, status="failed", error=str(e)[:500])
        if store.get_flag("report_writer_down") is None:
            store.set_flag("report_writer_down", str(time.time()))
            alerts.notify("Report writing failed (AI credit or key problem)",
                          f"Problem began: {_when(time.time())}\n\nNo AI provider could write a report, most likely because the credit "
                          "ran out or a key is wrong. If auto-reload is on at your provider, the credit refills by itself and "
                          "paid orders are retried every few minutes for 30 days. If it is off, top up in the provider's billing page. "
                          "Check that the card on file works.\n\nDetails: " + str(e)[:300])
    except Exception as e:
        app.logger.exception("report job failed for %s", order_id)
        store.update(order_id, status="failed", error=str(e)[:500])
        o = store.get(order_id)
        if (o.get("attempts") or 0) <= 1:
            alerts.notify(f"Report failed for {o['domain']}", str(e)[:500])


def start_job(order_id):
    threading.Thread(target=run_order, args=(order_id,), daemon=True).start()


def resume_pending():
    """After a restart, pick up any paid orders whose report wasn't finished."""
    store.reset_running()
    for oid in store.pending_runs():
        start_job(oid)


resume_pending()


def retry_failed():
    """Re-queue recently paid orders that failed (e.g. the AI provider ran out of credit) so they finish on their own."""
    if not get_configured_providers():
        return 0
    ids = store.retryable(RETRY_MAX_AGE)
    for oid in ids:
        store.update(oid, status="paid", error=None)
        start_job(oid)
    return len(ids)


def _retry_loop():
    while True:
        time.sleep(RETRY_EVERY)
        try:
            retry_failed()
        except Exception:
            app.logger.exception("retry loop error")


threading.Thread(target=_retry_loop, daemon=True).start()

if __name__ == "__main__":
    print(f"\nDomainGuard site — http://localhost:5000   (payments mode: {PAYMENTS_MODE})\n")
    app.run(port=5000)
