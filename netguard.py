"""
Network safety for a public-facing scanner.

A site that fetches whatever domain a stranger types in must never be tricked into
touching private or internal addresses (SSRF). Every outbound request to a
user-supplied host goes through this module.
"""
import ipaddress
import os
import re
import socket
from collections import namedtuple
from urllib.parse import urljoin, urlparse

import requests

try:
    import dns.resolver
except ImportError:  # DNS verification is skipped if dnspython isn't installed
    dns = None

CONTACT = os.environ.get("DOMAINGUARD_CONTACT", "contact-not-set")
USER_AGENT = f"DomainGuard/1.0 (passive security check; contact: {CONTACT})"
MAX_BODY = 200_000
VERIFY_PREFIX = "domainguard-verify="

Resp = namedtuple("Resp", "status_code headers text size")

_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_DOMAIN_RE = re.compile(rf"^(?:{_LABEL}\.)+[a-z]{{2,63}}$")
_BLOCKED = (".local", ".localhost", ".internal", ".lan", ".home", ".corp", ".test", ".invalid", ".example", ".onion")


def normalize_domain(raw: str) -> str:
    """Turn user input into a bare, valid public domain name, or raise ValueError."""
    d = (raw or "").strip().lower()
    d = re.sub(r"^[a-z][a-z0-9+.-]*://", "", d)
    d = re.split(r"[/?#]", d, maxsplit=1)[0].rstrip(".")
    if "@" in d or ":" in d:
        raise ValueError("Enter just the domain name, like example.com.")
    try:
        d = d.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValueError("That doesn't look like a valid domain name.")
    if d.startswith("www."):
        d = d[4:]
    if len(d) > 253 or not _DOMAIN_RE.match(d) or d.endswith(_BLOCKED):
        raise ValueError("That doesn't look like a valid public domain name.")
    return d


def public_ips(host: str) -> list:
    """Resolve host; raise ValueError unless every address is a public internet address."""
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError):
        raise ValueError(f"{host} does not resolve")
    ips = sorted({info[4][0] for info in infos})
    if not ips:
        raise ValueError(f"{host} does not resolve")
    for ip in ips:
        addr = ipaddress.ip_address(ip.split("%")[0])
        if addr.version == 6 and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        if not addr.is_global:
            raise ValueError("That address is not a public internet host")
    return ips


def _chunks(resp):
    total = 0
    for chunk in resp.iter_content(8192):
        total += len(chunk)
        yield chunk
        if total >= MAX_BODY:
            break


def safe_get(url: str, timeout: int = 8, max_redirects: int = 5, headers: dict = None) -> Resp:
    """GET that only ever talks to public hosts: re-checks every redirect hop, limits ports and body size."""
    hdrs = {"User-Agent": USER_AGENT, **(headers or {})}
    for _ in range(max_redirects + 1):
        p = urlparse(url)
        if p.scheme not in ("http", "https") or not p.hostname:
            raise ValueError("unsupported URL")
        if p.port not in (None, 80, 443):
            raise ValueError("unsupported port")
        public_ips(p.hostname)
        r = requests.get(url, timeout=timeout, headers=hdrs, allow_redirects=False, stream=True)
        try:
            if r.is_redirect and r.headers.get("location"):
                url = urljoin(url, r.headers["location"])
                continue
            body = b"".join(_chunks(r))
            text = body.decode(r.encoding or "utf-8", errors="replace")
            return Resp(r.status_code, r.headers, text, len(body))
        finally:
            r.close()
    raise requests.TooManyRedirects("too many redirects")


def verify_ownership(domain: str, token: str) -> tuple:
    """(True, method) if the token is published via DNS TXT or a well-known file on the domain."""
    expected = {token, VERIFY_PREFIX + token}
    if dns is not None:
        try:
            for rdata in dns.resolver.resolve(f"_domainguard.{domain}", "TXT", lifetime=6):
                value = b"".join(rdata.strings).decode("utf-8", "ignore").strip().strip('"')
                if value in expected:
                    return True, "dns"
        except Exception:
            pass
    for scheme in ("https", "http"):
        try:
            r = safe_get(f"{scheme}://{domain}/.well-known/domainguard-verify.txt", timeout=6)
            if r.status_code == 200 and r.text.strip() in expected:
                return True, "file"
        except Exception:
            continue
    return False, "not found"
