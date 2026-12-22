"""Shared helpers for the command-line scripts (local administration only)."""
import getpass
import sys

from app.extensions import db
from app.passwords import weakness
from app.models import CreditLedger, SecurityEvent, User


def actor() -> str:
    try:
        return f"cli:{getpass.getuser()}"
    except Exception:
        return "cli:unknown"


def ask_new_password(prompt=getpass.getpass) -> str:
    """Password is typed hidden: it never appears in argv or the shell history."""
    pw = prompt("New password (min 10 chars): ")
    if len(pw) < 10 or len(pw) > 128:
        sys.exit("Password must be 10-128 characters.")
    if weakness(pw):
        sys.exit(weakness(pw))
    if prompt("Repeat password: ") != pw:
        sys.exit("Passwords do not match.")
    return pw


def log_event(action: str, target: str, detail: str = "") -> None:
    db.session.add(SecurityEvent(actor=actor(), action=action, target=target[:255], detail=detail[:255]))


def change_credit(user: User, delta_piastres: int, reason: str) -> None:
    user.store_credit += delta_piastres
    db.session.add(
        CreditLedger(user_id=user.id, delta=delta_piastres, actor=actor(), reason=reason[:255])
    )
