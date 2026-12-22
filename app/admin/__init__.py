from flask import Blueprint, abort, current_app, redirect, request, session, url_for
from flask_login import current_user

bp = Blueprint("admin", __name__, url_prefix="/admin")


@bp.before_request
def require_admin():
    # runs before EVERY admin route (GET and POST): complete mediation
    if not current_user.is_authenticated:
        return current_app.login_manager.unauthorized()
    if not current_user.is_admin:
        abort(403)
    # an admin whose account has TOTP must have passed it in THIS session
    if current_user.totp_enabled and not session.get("mfa_ok"):
        abort(403)
    # no TOTP yet: the only thing an admin may do is set it up
    if (
        current_app.config["ADMIN_REQUIRE_TOTP"]
        and not current_user.totp_enabled
        and request.endpoint != "admin.totp_setup"
    ):
        return redirect(url_for("admin.totp_setup"))


from . import routes  # noqa: E402,F401
