"""TOTP (RFC 6238) with only the standard library: HMAC-SHA1, 30 s step, 6 digits."""
import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

STEP = 30
DIGITS = 6
WINDOW = 1  # accept the previous / current / next step (clock drift)


def new_secret() -> str:
    # 160 bits, base32 without padding (what authenticator apps expect)
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _hotp(secret: str, counter: int) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**DIGITS)
    return str(code).zfill(DIGITS)


def current_step(now=None) -> int:
    return int((time.time() if now is None else now) // STEP)


def verify(secret: str, code: str, last_used_step=None, now=None):
    """Return the matched time-step (int) or None.

    Steps <= last_used_step are refused: a code can be used once (replay protection)."""
    code = (code or "").strip().replace(" ", "")
    if not secret:
        return None
    if len(code) != DIGITS or not code.isdigit():
        return None
    step_now = current_step(now)
    matched = None
    for delta in range(-WINDOW, WINDOW + 1):  # always check all, constant-ish time
        step = step_now + delta
        if hmac.compare_digest(_hotp(secret, step), code) and matched is None:
            matched = step
    if matched is None:
        return None
    if last_used_step is not None and matched <= last_used_step:
        return None
    return matched


def provisioning_uri(secret: str, email: str, issuer: str = "SecureShop") -> str:
    label = quote(f"{issuer}:{email}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}&digits={DIGITS}&period={STEP}"


def group(secret: str) -> str:
    return " ".join(secret[i : i + 4] for i in range(0, len(secret), 4))
