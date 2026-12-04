"""Run with:  python tests/test_site.py      (no network, no API credit, uses a temporary database)"""
import json, os, re, sys, tempfile, time

tmp = tempfile.mkdtemp()
os.environ.update(DOMAINGUARD_DB=os.path.join(tmp, "t.db"), REPORTS_DIR=os.path.join(tmp, "reports"), ANTHROPIC_API_KEY="x")
for k in ("ADMIN_KEY", "DOMAINGUARD_CONTACT", "OPERATOR_NAME", "GOVERNING_LAW", "SMTP_HOST", "ALERT_EMAIL",
          "SECRET_KEY", "DOMAINGUARD_ENV", "PAYMENTS_MODE", "PRICE_DISPLAY"):
    os.environ.pop(k, None)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import app as A, store

def ok(name): print("PASS", name)
new = lambda: A.app.test_client()
def token(c, path): return re.search(r'name="_csrf" value="([^"]+)"', c.get(path).data.decode()).group(1)
def post(c, path, data, form_page=None): return c.post(path, data={**data, "_csrf": token(c, form_page or path)})
def wait_until(cond, t=10):
    end = time.time() + t
    while time.time() < end:
        if cond(): return True
        time.sleep(0.1)
    return False

# ---------- welcome page
anon = new()
home = anon.get("/").data.decode()
assert "Sign in" in home and "Sign up" in home and "My reports" not in home; ok("logged-out nav shows Sign in and Sign up")
assert "$4.99" in home and "$2.99" not in home and "$25" not in home; ok("price is $4.99")
assert 'id="tutorial"' in home and home.count("data-scene=") == 4 and home.count("data-caption=") == 4 and home.count('class="t-dot"') == 4 and "tutorial.js" in home and "is-playing" in home; ok("the welcome page opens with the walkthrough (4 scenes, 4 captions, autoplay)")
for p_ in ("/signup", "/login"):
    h = new().get(p_).data.decode()
    assert 'id="tutorial"' not in h and "tutorial.js" not in h; 
ok("sign-up and sign-in pages no longer carry the animation")
assert 'name="domain"' in home and 'name="email"' in home and "Start my audit" in home and "you agree to our" in home; ok("welcome page has the audit form with the consent line")
assert A.app.secret_key and store.get_flag("secret_key") == A.app.secret_key; ok("signing key is generated and saved")

# ---------- no free peek
assert "sample-report" not in home and "Sample report" not in home and anon.get("/static/sample-report.pdf").status_code == 404; ok("no sample report anywhere")
assert anon.post("/check", data={"domain": "acme-supplies.com"}).status_code == 404; ok("the free check is gone")
low = anon.get("/terms").data.decode().lower() + anon.get("/privacy").data.decode().lower() + home.lower()
assert "free check" not in low and "quick check" not in low and "free trial" not in low; ok("no mention of a free check or trial in the pages or legal text")

# ---------- design: no third-party resources, no inline code, hidden attribute respected
for p_ in ("/", "/signup", "/login"):
    html = new().get(p_).data.decode()
    assert not re.search(r"<script(?![^>]*\bsrc=)", html) and ' style="' not in html, p_
    assert "fonts.googleapis" not in html and "fonts.gstatic" not in html and not re.search(r'(src|href)="https?://', html), p_
ok("pages use no inline scripts or styles and load nothing from other companies")
csp = anon.get("/").headers["Content-Security-Policy"]; assert "googleapis" not in csp and "frame-ancestors 'none'" in csp; ok("security policy no longer allows third-party fonts")
css = anon.get("/static/style.css").data.decode()
assert "[hidden]{display:none!important}" in css and "@import" not in css and "url(http" not in css; ok("stylesheet keeps Pause hidden until play and loads nothing external")
for f in ("boot.js", "ui.js", "tutorial.js"): assert anon.get(f"/static/{f}").status_code == 200, f
ok("scripts are served")
assert "#0866FF" in css and "system-ui" in css and "border-radius:999px" in css and "translateY(-2px)" in css and "translateY(-4px)" in css; ok("new palette, system font stack, pill buttons and the lift transitions are present")

# ---------- ordering from the welcome page
A._hits.clear()
r = anon.post("/order", data={"domain": "localhost", "email": "a@example.org"}); assert r.status_code == 400 and b"valid" in r.data and b'value="a@example.org"' in r.data
r = anon.post("/order", data={"domain": "a@b.com", "email": "a@example.org"}); assert r.status_code == 400 and b"Enter just the domain" in r.data
r = anon.post("/order", data={"domain": "acme-supplies.com", "email": "nope"}); assert r.status_code == 400 and b"look right" in r.data and b'value="acme-supplies.com"' in r.data; ok("bad domain or email shows a friendly message and keeps what was typed")

# ---------- sign up
A._hits.clear(); c = new()
assert c.post("/signup", data={"email": "ann@example.org", "password": "correct-horse-9"}).status_code == 400; ok("sign-up without a security token is refused")
token(c, "/signup")
assert c.post("/signup", data={"email": "ann@example.org", "password": "correct-horse-9", "_csrf": "wrong"}).status_code == 400; ok("sign-up with a wrong token is refused")
r = post(c, "/signup", {"email": "not-an-email", "password": "correct-horse-9"}); assert r.status_code == 400 and b"look right" in r.data
r = post(c, "/signup", {"email": "ann@example.org", "password": "short"}); assert r.status_code == 400 and b"at least 8" in r.data
r = post(c, "/signup", {"email": "ann@example.org", "password": "password1"}); assert r.status_code == 400 and b"too common" in r.data; ok("sign-up checks the email and password")
r = post(c, "/signup", {"email": "Ann@Example.org", "password": "correct-horse-9"})
assert r.status_code == 302 and r.headers["Location"].endswith("/account"); ok("sign-up creates the account and signs in")
u = store.get_user_by_email("ann@example.org")
assert u and u["password_hash"] != "correct-horse-9" and u["password_hash"].split(":")[0] in ("scrypt", "pbkdf2"); ok("password is stored as a salted hash, never as text")
home2 = c.get("/").data.decode(); assert "Sign out" in home2 and "My reports" in home2 and "Sign up" not in home2 and 'value="ann@example.org"' in home2; ok("signed-in nav switches, and the audit form is pre-filled with the account email")
setc = r.headers.get("Set-Cookie", ""); assert "HttpOnly" in setc and "SameSite=Lax" in setc; ok("login cookie is HttpOnly and SameSite=Lax")
assert post(new(), "/signup", {"email": "ANN@example.org", "password": "another-pass-1"}).status_code == 409; ok("same email can't register twice (case-insensitive)")

# ---------- sign out / access
assert post(c, "/logout", {}, "/account").status_code == 302
r = c.get("/account"); assert r.status_code == 302 and "/login" in r.headers["Location"]; ok("sign out ends the session")
assert anon.get("/account").status_code == 302; ok("My reports needs a sign-in")
assert anon.get("/logout").status_code == 405; ok("sign-out can't be triggered by a plain link")

# ---------- sign in
A._hits.clear(); c2 = new()
r = post(c2, "/login", {"email": "ann@example.org", "password": "wrong-password"}); assert r.status_code == 401 and b"email or password is wrong" in r.data
r = post(c2, "/login", {"email": "nobody@example.org", "password": "whatever-123"}); assert r.status_code == 401 and b"email or password is wrong" in r.data; ok("wrong password and unknown email get the same message")
r = post(c2, "/login", {"email": "ann@example.org", "password": "correct-horse-9"}); assert r.status_code == 302 and r.headers["Location"].endswith("/account"); ok("correct password signs in")
A._hits.clear(); c4 = new()
codes = [post(c4, "/login", {"email": "ann@example.org", "password": f"guess-{i}-xx"}).status_code for i in range(12)]
assert codes[0] == 401 and 429 in codes; ok("repeated wrong guesses are rate limited"); A._hits.clear()

# ---------- orders and accounts
r = c2.post("/order", data={"domain": "acme-supplies.com", "email": "ann@example.org"}); assert r.status_code == 302
oid = r.headers["Location"].rsplit("/", 1)[1]
assert store.get(oid)["user_id"] == u["id"] and b"acme-supplies.com" in c2.get("/account").data; ok("an order started while signed in appears under My reports")
gid = anon.post("/order", data={"domain": "guest-site.com", "email": "guest@example.org"}).headers["Location"].rsplit("/", 1)[1]
assert store.get(gid)["user_id"] is None and b"guest-site.com" not in c2.get("/account").data; ok("a guest order is not attached to anyone's account")
assert anon.get(f"/order/{gid}").status_code == 200 and anon.get(f"/order/{oid}").status_code == 200; ok("order links still work without signing in")
op = anon.get(f"/order/{gid}").data.decode(); assert 'class="step-dot"' in op and 'class="dot"' not in op and "Send them this message" in op; ok("order page uses its own step markers and still has the forwardable message")
c5 = new(); post(c5, "/signup", {"email": "bob@example.org", "password": "bobs-secret-77"})
assert b"acme-supplies.com" not in c5.get("/account").data; ok("one account never sees another's reports")

# ---------- password reset
A._hits.clear()
real_conf, real_send = A.mailer.configured, A.mailer.send
mails = []
A.mailer.configured = lambda: True
A.mailer.send = lambda to, subject, body, **k: mails.append((to, subject, body)) or True
c6 = new()
r = post(c6, "/forgot", {"email": "ann@example.org"}); assert r.status_code == 200 and b"on its way" in r.data
r = post(c6, "/forgot", {"email": "nobody@example.org"}); assert r.status_code == 200 and b"on its way" in r.data
assert wait_until(lambda: len(mails) >= 1); time.sleep(0.3)
assert len(mails) == 1 and mails[0][0] == "ann@example.org"; ok("reset email goes only to real accounts, but the page answers the same either way")
tok = re.search(r"/reset/(\S+)", mails[0][2]).group(1)
assert b"Choose a new password" in c6.get(f"/reset/{tok}").data; ok("reset link opens the new-password page")
r = post(c6, f"/reset/{tok}", {"password": "brand-new-pass-1"})
assert r.status_code == 302 and b"acme-supplies.com" in c6.get("/account").data; ok("new password is saved and the user is signed in")
assert new().get(f"/reset/{tok}").status_code == 400; ok("a reset link works only once")
c7 = new()
assert post(c7, "/login", {"email": "ann@example.org", "password": "correct-horse-9"}).status_code == 401
assert post(c7, "/login", {"email": "ann@example.org", "password": "brand-new-pass-1"}).status_code == 302; ok("old password stops working, new one works")
mails.clear(); A.RESET_MAX_AGE = -1
post(new(), "/forgot", {"email": "ann@example.org"}); assert wait_until(lambda: len(mails) == 1)
t2 = re.search(r"/reset/(\S+)", mails[0][2]).group(1); assert new().get(f"/reset/{t2}").status_code == 400; A.RESET_MAX_AGE = 3600; ok("expired reset links are refused")
A.mailer.configured = lambda: False
assert b"isn't set up" in new().get("/forgot").data; ok("reset page says so when email isn't set up")
A.mailer.configured, A.mailer.send = real_conf, real_send

# ---------- legal text
priv = new().get("/privacy").data.decode()
assert "one cookie" in priv and "salted hash" in priv and "don't load fonts" in priv and "Google Fonts" not in priv; ok("privacy page describes the cookie and account data, with no third-party fonts")
assert "Accounts" in new().get("/terms").data.decode(); ok("terms cover accounts")

# ---------- guest purchase flow
A._hits.clear()
A.scanner.run_full = lambda d: A.scanner._finish({"domain": d, "mode": "full", "headers": {"present": {}, "missing": [], "server_header": "x"},
    "ssl": {"error": None, "days_until_expiry": 100, "weak_protocol": False, "protocol": "TLSv1.3"}, "exposed_files": {"exposed_paths": []}, "subdomains": {"subdomains": []}})
A.generate_report_markdown = lambda f: "# Security Audit Report: flow-site.com\n\n## Executive Summary\nTest report.\n"
A.alerts.notify = lambda s, b: None; A.mailer.send = lambda *a, **k: False
fid = anon.post("/order", data={"domain": "flow-site.com", "email": "flow@example.org"}).headers["Location"].rsplit("/", 1)[1]
A.netguard.verify_ownership = lambda d, t: (False, "not found")
anon.post(f"/dev/pay/{fid}"); anon.post(f"/order/{fid}/verify"); assert store.get(fid)["status"] == "awaiting_verification"; ok("payment can't skip ownership proof")
A.netguard.verify_ownership = lambda d, t: (True, "dns")
anon.post(f"/order/{fid}/verify"); assert store.get(fid)["status"] == "awaiting_payment"; ok("ownership proof unlocks payment")
assert "All sales are final" in anon.get(f"/order/{fid}").data.decode(); ok("the pay step tells people all sales are final before they pay")
assert b"$4.99" in anon.get(f"/checkout/{fid}").data; ok("test checkout shows $4.99")
anon.post(f"/dev/pay/{fid}"); assert wait_until(lambda: store.get(fid)["status"] == "complete")
assert anon.get(f"/order/{fid}/report.pdf").data[:4] == b"%PDF"; ok("a paid, verified order produces a PDF report")
scans = []; A.scanner.run_full = lambda d: scans.append(d)
ou = store.create_order("x@example.org", "unverified.com"); store.update(ou["id"], status="paid", paid_at=time.time()); A.start_job(ou["id"])
assert wait_until(lambda: store.get(ou["id"])["status"] == "failed") and scans == []; ok("a paid but unverified order is never scanned")

# ---------- legal pages: no refunds, no personal name, default contact email
terms, privacy, refunds = (new().get(p_).data.decode() for p_ in ("/terms", "/privacy", "/refunds"))
for name, html in (("terms", terms), ("privacy", privacy), ("refunds", refunds), ("welcome page", home)):
    assert "UMAR" not in html.upper() or "UMAR" not in html, name
assert "UMAR" not in terms.upper() and "UMAR" not in privacy.upper() and "run by" not in terms and "run by" not in privacy; ok("terms and privacy pages don't name a person")
assert "These terms apply when you use DomainGuard" in terms; ok("terms name the service as DomainGuard")
assert all("uf2317296@gmail.com" in h for h in (terms, privacy, refunds, home)); ok("the contact email is uf2317296@gmail.com on the site and the legal pages")
assert "All sales are final" in refunds and "don't offer refunds" in refunds and "full refund" not in refunds.lower() and "72 hours" not in refunds + terms; ok("refund page says all sales are final, with no refund promise anywhere")
assert "keep retrying" in refunds and "keep retrying" in terms; ok("the remedy offered is to keep retrying until the report is delivered")
assert "handle refunds" not in privacy; ok("privacy page no longer mentions handling refunds")
assert A.RETRY_MAX_AGE == 30 * 24 * 3600; ok("paid orders are retried for 30 days")

# ---------- percentage scores instead of High / Medium / Low
import report_generator as RG
from reportlab.platypus import KeepTogether, Paragraph, Table
sc = A.scanner
assert [sc.band(p) for p in (100, 80, 79, 50, 21, 20, 0, None)] == ["green", "green", "orange", "orange", "orange", "red", "red", "grey"]; ok("colour rule: 80 to 100% green, 21 to 79% orange (50% included), 20% and below red")
def mk(missing=(), exposed=(), tls_error=None, subs=(), unreachable=False):
    h = {"present": {}, "missing": [{"header": m} for m in missing], "server_header": "x"}
    if unreachable: h["error"] = "no route"
    return sc._finish({"domain": "x.com", "mode": "full", "headers": h,
        "ssl": {"error": "no route" if unreachable else tls_error, "days_until_expiry": None if (unreachable or tls_error) else 200, "weak_protocol": False, "protocol": "TLSv1.3"},
        "exposed_files": {"exposed_paths": [{"path": p, "status": 200, "size_bytes": 5} for p in exposed]},
        "subdomains": {"subdomains": []}, "interesting_subdomains": list(subs)})
clean = mk(); assert clean["score"] == 100 and clean["band"] == "green" and all(a["percent"] == 100 and a["band"] == "green" for a in clean["areas"]); ok("a healthy site scores 100% and every area is green")
two = mk(missing=("Strict-Transport-Security", "Content-Security-Policy"))
assert [i["percent"] for i in two["issues"]] == [50, 50] and two["score"] == 76 and two["band"] == "orange"
assert {a["name"]: a["percent"] for a in two["areas"]}["Security headers"] == 45; ok("two missing headers: each item 50% (orange), headers area 45%, overall 76% (orange)")
leak = mk(exposed=(".env",)); assert leak["score"] == 20 and leak["band"] == "red" and {a["name"]: a["percent"] for a in leak["areas"]}["Exposed files"] == 10; ok("an exposed private file forces the overall score down to 20% (red)")
old = mk(tls_error="certificate has expired"); assert old["score"] <= 35 and {a["name"]: a["percent"] for a in old["areas"]}["SSL certificate"] == 20; ok("an expired certificate caps the score and shows 20% (red)")
gone = mk(unreachable=True); assert gone["score"] is None and gone["band"] == "grey" and all(a["percent"] is None for a in gone["areas"]); ok("a site we couldn't reach shows 'couldn't check', never a made-up number")
assert all("percent" in i and "area" in i for i in leak["issues"]); ok("every finding carries a percentage and an area")

mixed = mk(missing=("Strict-Transport-Security", "Content-Security-Policy"), exposed=(".git/config",), subs=("staging.x.com",))
md = "# Security Audit Report: x.com\n\n## Summary\nTest.\n\n## What we found\n" + "".join(f"### {i['title']}\n- What it is: a\n- Why it matters: b\n- How to fix it: c\n\n" for i in mixed["issues"]) + "## What to fix first\n1. First\n"
def flat(fls):
    for fl in fls:
        if isinstance(fl, KeepTogether): yield from flat(fl._content)
        else: yield fl
story = list(flat(RG._build_story(md, "x.com", None, None, mixed)))
def texts(fl):
    if isinstance(fl, Paragraph): yield fl.getPlainText()
    elif isinstance(fl, Table):
        for row in fl._cellvalues:
            for cell in row:
                for sub in (cell if isinstance(cell, list) else [cell]): yield from texts(sub)
alltext = " | ".join(t_ for fl in story for t_ in texts(fl))
assert not re.search(r"\b(High|Medium|Low|Critical)\b", alltext) and "Risk" not in alltext; ok("the PDF never uses High, Medium, Low or Risk")
assert "20%" in alltext and "10%" in alltext and "50%" in alltext and "How to read the colours" in alltext and "Score by area" in alltext; ok("the PDF shows the overall score, the area scores and the colour guide")
badges = []
for fl in story:
    if isinstance(fl, Table) and len(fl._cellvalues) == 1 and len(fl._cellvalues[0]) == 2 and isinstance(fl._cellvalues[0][1], Paragraph):
        txt = fl._cellvalues[0][1].getPlainText()
        if re.fullmatch(r"\d+%", txt): badges.append((txt, RG._hex([c for c in fl._bkgrndcmds if c[0] == "BACKGROUND"][0][3])))
want = sorted((f"{i['percent']}%", RG._hex(RG.BAND_COLORS[sc.band(i["percent"])])) for i in mixed["issues"])
assert sorted(badges) == want and ("10%", "#e41e3f") in badges and ("50%", "#f5821f") in badges; ok("each finding has a percentage badge in the right colour (10% red, 50% orange)")
out = os.path.join(tmp, "x.pdf"); RG._markdown_to_pdf(md, out, "x.com", None, None, mixed); assert open(out, "rb").read(4) == b"%PDF"; ok("the PDF file is written")
assert "I will" not in RG.REPORT_PROMPT and "plain words" in RG.REPORT_PROMPT and "Never write percentages" in RG.REPORT_PROMPT; ok("the AI is told to write simply and never to write the numbers itself")

pg = anon.get(f"/order/{fid}").data.decode()
assert 'class="score-green"' in pg and "100%" in pg and "Grade" not in pg; ok("the order page shows a coloured percentage, not a letter grade")
caught = []; real_mail = A.mailer.send
A.mailer.send = lambda to, subject, body, **k: caught.append(body) or True
A.email_report(store.get(fid), os.path.join(A.REPORTS_DIR, f"{fid}.pdf"), json.loads(store.get(fid)["findings"]))
A.mailer.send = real_mail
assert caught and "Security score: 100%" in caught[0] and "Grade" not in caught[0]; ok("the report email shows the percentage")

# ---------- admin pages
assert b">Save<" in anon.get("/admin/settings").data and b"Accounts: 2" in anon.get("/admin/status").data; ok("admin settings page has Save; status page counts accounts")
print("\nALL CHECKS PASSED")
