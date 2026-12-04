"""Sending email over SMTP. Settings come from environment variables (never the database):
SMTP_HOST, SMTP_PORT (default 465 = SSL; 587 uses STARTTLS), SMTP_USER, SMTP_PASSWORD, SMTP_FROM (optional).
Gmail: smtp.gmail.com, 465, your address, and an App Password."""
import logging
import os
import smtplib
import ssl
from email.message import EmailMessage

log = logging.getLogger("domainguard.mail")


def configured():
    return bool(os.environ.get("SMTP_HOST"))


def send(to, subject, body, attachment=None, attachment_name="report.pdf", reply_to=None):
    """Returns True if the message was handed to the mail server, False if email isn't set up or failed."""
    if not configured():
        return False
    try:
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = os.environ.get("SMTP_FROM") or os.environ.get("SMTP_USER") or to
        msg["To"] = to
        if reply_to:
            msg["Reply-To"] = reply_to
        msg.set_content(body)
        if attachment:
            with open(attachment, "rb") as f:
                msg.add_attachment(f.read(), maintype="application", subtype="pdf", filename=attachment_name)
        host, port = os.environ["SMTP_HOST"], int(os.environ.get("SMTP_PORT", "465"))
        ctx = ssl.create_default_context()
        if port == 465:
            server = smtplib.SMTP_SSL(host, port, context=ctx, timeout=20)
        else:
            server = smtplib.SMTP(host, port, timeout=20)
            server.starttls(context=ctx)
        with server as s:
            if os.environ.get("SMTP_USER"):
                s.login(os.environ["SMTP_USER"], os.environ.get("SMTP_PASSWORD", ""))
            s.send_message(msg)
        return True
    except Exception:
        log.exception("could not send email")
        return False
