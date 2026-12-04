"""Owner alerts: always logged, and emailed to ALERT_EMAIL when email is set up (see mailer.py)."""
import logging
import os

import mailer

log = logging.getLogger("domainguard.alerts")


def notify(subject, body):
    log.warning("ALERT: %s | %s", subject, body)
    to = os.environ.get("ALERT_EMAIL")
    return mailer.send(to, f"[DomainGuard] {subject}", body) if to else False
