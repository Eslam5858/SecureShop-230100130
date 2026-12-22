import hashlib
import hmac

from flask import request, current_app

from .models import ph

# A real Argon2id hash of a throw-away value. Verifying against it when the account does
# not exist makes "unknown email" cost exactly as much as "wrong password".
_DUMMY_HASH = ph.hash("not-a-real-password-just-for-timing")


def dummy_verify(password: str) -> None:
    try:
        ph.verify(_DUMMY_HASH, password)
    except Exception:
        pass


def client_ip() -> str:
    # request.remote_addr is already the real client IP when ProxyFix is active
    # (TRUSTED_PROXY_COUNT > 0); otherwise it is the direct peer. Never read
    # X-Forwarded-For by hand: it is attacker-controlled.
    return request.remote_addr or "unknown"


def pw_fingerprint(password_hash: str) -> str:
    """Opaque tag of the current password. Stored in the session cookie and in email
    tokens; when the password changes the tag changes and every old session/token dies.
    HMAC'd with the secret so no part of the real hash is exposed to the client."""
    key = current_app.config["SECRET_KEY"].encode()
    return hmac.new(key, password_hash.encode(), hashlib.sha256).hexdigest()[:24]


def session_tag(user) -> str:
    """Changes on password change and on logout."""
    return pw_fingerprint(f"{user.password_hash}:{user.session_version}")


def key_hash(value: str) -> str:
    """Short stable id for rate-limit keys (keeps emails out of Redis / memory dumps)."""
    return hashlib.sha256(value.encode()).hexdigest()[:32]
