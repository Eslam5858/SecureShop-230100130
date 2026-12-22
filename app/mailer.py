"""Outgoing email. SMTP when MAIL_SERVER is set, console print in development otherwise.

Sending happens in a background thread so the request time does not depend on whether an
email was sent (this matters for user-enumeration timing)."""
import smtplib
import ssl
import threading
from email.message import EmailMessage

from flask import current_app


def _deliver(cfg, msg):
    try:
        if cfg["MAIL_SERVER"]:
            with smtplib.SMTP(cfg["MAIL_SERVER"], cfg["MAIL_PORT"], timeout=15) as smtp:
                if cfg["MAIL_USE_TLS"]:
                    smtp.starttls(context=ssl.create_default_context())
                if cfg["MAIL_USERNAME"]:
                    smtp.login(cfg["MAIL_USERNAME"], cfg["MAIL_PASSWORD"] or "")
                smtp.send_message(msg)
        else:
            print(f"\n[EMAIL SIMULATION] To: {msg['To']} | {msg['Subject']}\n{msg.get_content()}\n")
    except Exception as exc:  # never leak delivery errors to the visitor
        print(f"[mailer] delivery failed: {exc!r}")


def send_email(to: str, subject: str, body: str) -> None:
    app = current_app._get_current_object()
    msg = EmailMessage()  # rejects CR/LF in headers -> no header injection
    msg["From"] = app.config["MAIL_FROM"]
    msg["To"] = to
    msg["Subject"] = subject
    msg.set_content(body)

    outbox = app.config.get("MAIL_OUTBOX")
    if outbox is not None:  # tests
        outbox.append(msg)
        return
    cfg = {k: app.config.get(k) for k in (
        "MAIL_SERVER", "MAIL_PORT", "MAIL_USERNAME", "MAIL_PASSWORD", "MAIL_USE_TLS")}
    if app.config.get("MAIL_SEND_ASYNC", True):
        threading.Thread(target=_deliver, args=(cfg, msg), daemon=True).start()
    else:
        _deliver(cfg, msg)
