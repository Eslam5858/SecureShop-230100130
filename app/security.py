from urllib.parse import urlsplit

from flask import request, abort
from flask_login import current_user

CSP = "; ".join(
    [
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self' data:",
        "object-src 'none'",
        "base-uri 'none'",
        "form-action 'self'",
        "frame-ancestors 'none'",
    ]
)


def init_security(app):
    allowed = {"127.0.0.1", "localhost", urlsplit(app.config["PUBLIC_URL"]).hostname}

    @app.before_request
    def check_host():
        if urlsplit("//" + request.host).hostname not in allowed:
            abort(400)

    @app.after_request
    def set_headers(resp):
        resp.headers["Content-Security-Policy"] = CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"

        # HSTS only makes sense over HTTPS
        if request.is_secure:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

        # logged-in pages must not be cached (Back button after logout shows nothing)
        if current_user.is_authenticated:
            resp.headers["Cache-Control"] = "no-store"
        return resp