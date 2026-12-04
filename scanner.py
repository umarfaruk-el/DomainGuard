"""
Scanner for the public site. Every request to a user-supplied host goes through netguard,
so it can only ever touch public internet hosts.

  passive = security headers + TLS only        (free quick check, any domain)
  full    = passive + exposed-file probe + subdomain discovery
            (paid audit; the domain's owner is verified first)
"""
import datetime
import re
import socket
import ssl
import time

import requests

from netguard import USER_AGENT, public_ips, safe_get

SECURITY_HEADERS = {
    "Strict-Transport-Security": "Tells browsers to always use HTTPS, blocking downgrade and SSL-stripping attacks",
    "Content-Security-Policy": "Limits where scripts and other resources can load from, reducing the damage from injected code",
    "X-Frame-Options": "Stops other sites from embedding your pages in a frame (clickjacking)",
    "X-Content-Type-Options": "Stops browsers from guessing file types, which blocks MIME-sniffing attacks",
    "Referrer-Policy": "Controls how much of your page URLs leak to other sites",
    "Permissions-Policy": "Restricts access to browser features such as camera, microphone and location",
}

# A path only counts as exposed if the CONTENT matches what that file should contain.
def _env_like(t):
    return len(re.findall(r"^[A-Z][A-Z0-9_]*\s*=", t, re.M)) >= 2

SIGNATURES = {
    ".env": _env_like,
    ".git/config": lambda t: "[core]" in t,
    ".git/HEAD": lambda t: t.strip().startswith("ref:"),
    "wp-config.php.bak": lambda t: "DB_PASSWORD" in t,
    "backup.sql": lambda t: bool(re.search(r"INSERT INTO|CREATE TABLE", t, re.I)),
    "config.php.bak": lambda t: "<?php" in t,
    ".aws/credentials": lambda t: "aws_secret_access_key" in t.lower(),
    "phpinfo.php": lambda t: "phpinfo()" in t or "PHP Version" in t,
    ".htaccess": lambda t: "RewriteEngine" in t or "AuthType" in t,
    "server-status": lambda t: "Apache Server Status" in t,
}
HTML_PATHS = {"phpinfo.php", "server-status"}

INTERESTING = ("staging", "stage", "dev", "test", "uat", "qa", "admin", "internal", "beta",
               "old", "backup", "vpn", "jenkins", "grafana", "kibana", "gitlab", "sandbox", "demo")


def _t(value, n=300):
    return str(value)[:n]


def check_headers(domain):
    url = f"https://{domain}"
    out = {"url": url, "present": {}, "missing": [], "error": None}
    try:
        r = safe_get(url)
        for name, why in SECURITY_HEADERS.items():
            if name in r.headers:
                out["present"][name] = _t(r.headers[name])
            else:
                out["missing"].append({"header": name, "why_it_matters": why})
        out["server_header"] = _t(r.headers.get("Server", "not disclosed"), 100)
        out["status_code"] = r.status_code
    except Exception as e:
        out["error"] = _t(e, 200)
    return out


def check_tls(domain):
    out = {"domain": domain, "error": None}
    try:
        public_ips(domain)
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as s:
                cert = s.getpeercert()
                out["protocol"] = s.version()
                out["expires"] = cert["notAfter"]
                out["days_until_expiry"] = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
                out["issuer"] = dict(x[0] for x in cert.get("issuer", ()))
                out["weak_protocol"] = out["protocol"] in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2")
    except Exception as e:
        out["error"] = _t(e, 200)
    return out


def check_exposed_files(domain):
    base = f"https://{domain}"
    exposed, errors = [], 0
    for path, looks_like in SIGNATURES.items():
        try:
            r = safe_get(f"{base}/{path}", timeout=6)
        except Exception:
            errors += 1
            continue
        if r.status_code != 200 or not r.text:
            continue
        head = r.text[:600].lower()
        if path not in HTML_PATHS and ("<html" in head or "<!doctype html" in head):
            continue  # an ordinary web page served for an unknown URL, not the file itself
        if looks_like(r.text):
            # file contents are never kept: only that it exists, and how big it is
            exposed.append({"path": path, "status": r.status_code, "size_bytes": r.size})
    has_security_txt = False
    try:
        r = safe_get(f"{base}/.well-known/security.txt", timeout=6)
        has_security_txt = r.status_code == 200 and "contact:" in r.text.lower()
    except Exception:
        pass
    return {"exposed_paths": exposed, "checked_count": len(SIGNATURES),
            "request_errors": errors, "has_security_txt": has_security_txt}


def check_subdomains(domain):
    out = {"subdomains": [], "total_found": 0, "error": None}
    for attempt in (1, 2):
        try:
            r = requests.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"},
                             timeout=20, headers={"User-Agent": USER_AGENT})
            if r.status_code == 200:
                names = set()
                for entry in r.json():
                    for name in entry.get("name_value", "").split("\n"):
                        name = name.strip().lower()
                        if name and "*" not in name:
                            names.add(name)
                out["total_found"] = len(names)
                out["subdomains"] = sorted(names)[:300]
                out["error"] = None
                return out
            out["error"] = f"certificate-log service returned {r.status_code}"
        except Exception as e:
            out["error"] = _t(e, 200)
        if attempt == 1:
            time.sleep(3)
    return out


def flag_interesting(subdomains):
    flagged = []
    for name in subdomains:
        label = name.split(".")[0]
        if any(label == w or label.startswith(w + "-") or label.endswith("-" + w) for w in INTERESTING):
            flagged.append(name)
    return sorted(set(flagged))


SEVERITY_PERCENT = {"critical": 10, "high": 20, "medium": 50, "low": 70}
AREAS = ("Security headers", "SSL certificate", "Exposed files", "Subdomains")


def band(percent):
    """Colour for a safety percentage: green 80 to 100, orange 21 to 79, red 20 and below, grey if unknown."""
    if percent is None:
        return "grey"
    return "green" if percent >= 80 else "orange" if percent > 20 else "red"


def build_issues(f):
    out = []

    def add(title, severity, weight, area):
        out.append({"title": title, "severity": severity, "weight": weight, "area": area,
                    "percent": SEVERITY_PERCENT[severity]})

    tls = f.get("ssl", {})
    err = (tls.get("error") or "").lower()
    days = tls.get("days_until_expiry")
    if "expired" in err:
        add("SSL certificate has expired", "high", 40, "SSL certificate")
    elif "certificate_verify_failed" in err:
        add("SSL certificate failed verification", "high", 30, "SSL certificate")
    elif days is not None and days < 30:
        add(f"SSL certificate expires in {max(days, 0)} days", "medium", 10, "SSL certificate")
    if tls.get("weak_protocol"):
        add(f"Outdated TLS version in use ({tls.get('protocol')})", "medium", 20, "SSL certificate")

    h = f.get("headers", {})
    if not h.get("error"):
        missing = {m["header"] for m in h.get("missing", [])}
        csp = h.get("present", {}).get("Content-Security-Policy", "")
        if "Strict-Transport-Security" in missing:
            add("Missing HSTS header", "medium", 12, "Security headers")
        if "Content-Security-Policy" in missing:
            add("Missing Content-Security-Policy header", "medium", 12, "Security headers")
        if "X-Frame-Options" in missing and "frame-ancestors" not in csp:
            add("Pages can be embedded in other sites (no clickjacking protection)", "low", 6, "Security headers")
        if "X-Content-Type-Options" in missing:
            add("Missing X-Content-Type-Options header", "low", 4, "Security headers")
        if "Referrer-Policy" in missing:
            add("Missing Referrer-Policy header", "low", 3, "Security headers")
        if "Permissions-Policy" in missing:
            add("Missing Permissions-Policy header", "low", 3, "Security headers")
        if re.search(r"\d+\.\d+", h.get("server_header", "")):
            add("Server header reveals software version", "low", 4, "Security headers")

    for e in f.get("exposed_files", {}).get("exposed_paths", []):
        add(f"Sensitive file publicly accessible: /{e['path']}", "critical", 40, "Exposed files")
    n = len(f.get("interesting_subdomains", []))
    if n:
        add(f"{n} non-production or internal-looking subdomain{'s' if n != 1 else ''} visible in certificate logs", "low", 5, "Subdomains")
    return sorted(out, key=lambda i: -i["weight"])


def area_scores(f):
    """One percentage per area: the lowest result in that area, minus 5 for each extra problem.
    None means the check couldn't run (so we say so instead of showing a made-up number)."""
    if f.get("unreachable"):  # nothing could be checked, so don't show any number
        return [{"name": n, "percent": None, "band": "grey"} for n in AREAS]
    ef = f.get("exposed_files")
    every_probe_failed = bool(ef) and ef.get("checked_count", 0) > 0 and ef.get("request_errors", 0) >= ef["checked_count"]
    could_not = {
        "Security headers": bool(f.get("headers", {}).get("error")),
        "SSL certificate": bool(f.get("ssl", {}).get("error")),
        "Exposed files": ef is None or every_probe_failed,
        "Subdomains": f.get("subdomains") is None or bool(f.get("subdomains", {}).get("error")),
    }
    out = []
    for name in AREAS:
        mine = [i["percent"] for i in f["issues"] if i["area"] == name]
        if mine:
            pct = max(0, min(mine) - 5 * (len(mine) - 1))
        elif could_not[name]:
            pct = None
        else:
            pct = 100
        out.append({"name": name, "percent": pct, "band": band(pct)})
    return out


def grade_for(score):
    return "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 65 else "D" if score >= 50 else "F"


def _finish(f):
    f["unreachable"] = bool(f.get("headers", {}).get("error") and f.get("ssl", {}).get("error"))
    f["issues"] = build_issues(f)
    score = max(0, 100 - sum(i["weight"] for i in f["issues"]))
    kinds = {i["severity"] for i in f["issues"]}
    if "critical" in kinds:      # a serious problem can't be hidden by everything else being fine
        score = min(score, 20)
    elif "high" in kinds:
        score = min(score, 35)
    f["score"] = None if f["unreachable"] else score
    f["band"] = band(f["score"])
    f["grade"] = grade_for(score)  # kept for older code; the site now shows percentages
    f["areas"] = area_scores(f)
    return f


def _now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def run_passive(domain):
    return _finish({"domain": domain, "mode": "passive", "scanned_at": _now(),
                    "headers": check_headers(domain), "ssl": check_tls(domain)})


def run_full(domain):
    f = {"domain": domain, "mode": "full", "scanned_at": _now(),
         "headers": check_headers(domain), "ssl": check_tls(domain),
         "exposed_files": check_exposed_files(domain), "subdomains": check_subdomains(domain)}
    f["interesting_subdomains"] = flag_interesting(f["subdomains"].get("subdomains", []))
    return _finish(f)
