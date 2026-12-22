"""Tiny schema upgrade for existing SQLite databases.

db.create_all() creates NEW tables but never alters existing ones, so databases made by
the old version miss the new columns. This adds them (idempotent, additive only)."""
import secrets

from sqlalchemy import inspect, text

from .extensions import db
from .secretbox import seal

COLUMNS = {
    "users": [
        ("totp_secret", "VARCHAR(64)"),
        ("totp_enabled", "BOOLEAN NOT NULL DEFAULT 0"),
        ("totp_last_step", "INTEGER"),
        ("session_version", "INTEGER NOT NULL DEFAULT 0"),
    ],
    "newsletter_subscribers": [("canonical", "VARCHAR(255)")],
    "orders": [("public_id", "VARCHAR(32)")],
}


def canonical_email(email: str) -> str:
    email = email.strip().lower()
    local, _, domain = email.partition("@")
    local = local.split("+", 1)[0]
    if domain in {"gmail.com", "googlemail.com"}:
        local = local.replace(".", "")
        domain = "gmail.com"
    return f"{local}@{domain}"


def upgrade_schema():
    insp = inspect(db.engine)
    with db.engine.begin() as conn:
        for table, cols in COLUMNS.items():
            if not insp.has_table(table):
                continue
            have = {c["name"] for c in insp.get_columns(table)}
            for name, ddl in cols:
                if name not in have:
                    conn.execute(text(f'ALTER TABLE {table} ADD COLUMN {name} {ddl}'))
        plain = conn.execute(text(
            "SELECT id, totp_secret FROM users "
            "WHERE totp_secret IS NOT NULL AND totp_secret NOT LIKE 'enc:%'"
        )).fetchall()
        for row_id, secret in plain:
            conn.execute(text("UPDATE users SET totp_secret=:s WHERE id=:i"),
                         {"s": seal(secret), "i": row_id})
        if insp.has_table("orders"):
            for (row_id,) in conn.execute(text("SELECT id FROM orders WHERE public_id IS NULL")).fetchall():
                conn.execute(text("UPDATE orders SET public_id=:p WHERE id=:i"),
                             {"p": secrets.token_urlsafe(16), "i": row_id})
            conn.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS uq_orders_public_id ON orders (public_id)"))
        if insp.has_table("newsletter_subscribers"):
            rows = conn.execute(
                text("SELECT id, email FROM newsletter_subscribers WHERE canonical IS NULL")
            ).fetchall()
            seen = {
                r[0]
                for r in conn.execute(
                    text("SELECT canonical FROM newsletter_subscribers WHERE canonical IS NOT NULL")
                )
            }
            for row_id, email in rows:
                canon = canonical_email(email)
                if canon in seen:
                    continue  # duplicate alias from the old version: leave NULL
                seen.add(canon)
                conn.execute(
                    text("UPDATE newsletter_subscribers SET canonical=:c WHERE id=:i"),
                    {"c": canon, "i": row_id},
                )
            conn.execute(
                text(
                    "CREATE UNIQUE INDEX IF NOT EXISTS uq_newsletter_canonical "
                    "ON newsletter_subscribers (canonical)"
                )
            )
