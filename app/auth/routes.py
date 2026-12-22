import time
from datetime import datetime, timezone
from urllib.parse import urlparse

from flask import render_template, redirect, url_for, flash, request, session, current_app
from flask_login import login_user, logout_user, login_required, current_user
from sqlalchemy import update

from . import bp
from .forms import RegisterForm, LoginForm, TotpForm, ResendForm, ConfirmForm
from .tokens import make_token, read_token
from .. import ratelimit, totp
from ..extensions import db
from ..mailer import send_email
from ..models import User
from ..utils import client_ip, dummy_verify, key_hash, pw_fingerprint, session_tag

GENERIC_ERROR = "Invalid email or password."
THROTTLED = "Too many attempts. Please wait a bit and try again."
PRE2FA_MAX_AGE = 300  # seconds between the password step and the code step


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _safe_next(target):
    # only allow relative redirects (prevents open redirect)
    if target and target.startswith("/") and not target.startswith(("//", "/\\")) and not urlparse(target).netloc:
        return target
    return url_for("home")


def _send_confirmation(user):
    token = make_token(user.id, user.password_hash)
    link = current_app.config["PUBLIC_URL"] + url_for("auth.confirm", token=token)
    send_email(
        user.email,
        "Confirm your SecureShop account",
        f"Open this link and press the confirm button (valid for 15 minutes):\n\n{link}\n\n"
        "If you did not create this account, ignore this email.",
    )


def _finish_login(user, next_url=None):
    session.pop("pre2fa", None)
    # a cart/coupon left by ANOTHER account in this browser must not follow this one
    if session.get("cart_owner") not in (None, user.id):
        session.pop("cart", None)
        session.pop("coupon", None)
        session.pop("checkout_token", None)
    session["cart_owner"] = user.id
    login_user(user)
    session["pwfp"] = session_tag(user)
    session["mfa_ok"] = bool(user.totp_enabled)
    session.permanent = True  # idle timeout = PERMANENT_SESSION_LIFETIME
    return redirect(_safe_next(next_url))


def _pad(started, seconds):
    left = seconds - (time.monotonic() - started)
    if left > 0:
        time.sleep(left)


# ------------------------------------------------------------------ register
@bp.route("/register", methods=["GET", "POST"])
def register():
    form = RegisterForm()
    if form.validate_on_submit():
        started = time.monotonic()
        ip = client_ip()
        if ratelimit.too_many(f"register:ip:{ip}", limit=5, window_seconds=3600):
            _pad(started, current_app.config["REGISTER_MIN_SECONDS"])
            flash("Too many requests. Please try again later.", "danger")
            return render_template("auth/register.html", form=form), 429

        email = form.email.data.strip().lower()
        user = User.query.filter_by(email=email).first()
        # an unconfirmed account belongs to nobody yet: the newest registration wins
        if user is None or (
            not user.is_confirmed
            and not ratelimit.too_many(f"resend:email:{key_hash(email)}", 3, 3600)
        ):
            user = user or User(email=email)
            user.set_password(form.password.data)  # one Argon2 hash
            db.session.add(user)
            db.session.commit()
            _send_confirmation(user)  # background thread: does not slow the response
        else:
            User(email=email).set_password(form.password.data)  # same Argon2 cost, discarded
        # every response takes at least the same time, whatever happened above
        _pad(started, current_app.config["REGISTER_MIN_SECONDS"])
        flash("If the email is valid, check your inbox for a confirmation link.", "info")
        return redirect(url_for("auth.login"))
    return render_template("auth/register.html", form=form)


# --------------------------------------------------------------------- login
@bp.route("/login", methods=["GET", "POST"])
def login():
    form = LoginForm()
    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        ip = client_ip()
        ip_key = f"login:ip:{ip}"
        acct_key = f"login:acct:{ip}:{key_hash(email)}"

        # keyed on the typed email string, so the answer is identical whether or not
        # the account exists
        if ratelimit.login_blocked(ip_key, acct_key):
            flash(THROTTLED, "danger")
            return render_template("auth/login.html", form=form), 429

        user = User.query.filter_by(email=email).first()
        if user is not None:
            password_ok = user.check_password(form.password.data)
        else:
            dummy_verify(form.password.data)  # same cost as a real verification
            password_ok = False

        usable = (
            password_ok
            and user.is_confirmed
            and not (user.locked_until and user.locked_until > _now())
        )
        if not usable:
            ratelimit.login_failed(ip_key, acct_key)
            flash(GENERIC_ERROR, "danger")
            return render_template("auth/login.html", form=form)

        ratelimit.login_succeeded(acct_key)
        next_url = request.args.get("next")
        if user.totp_enabled:
            session["pre2fa"] = {
                "uid": user.id,
                "fp": pw_fingerprint(user.password_hash),
                "ts": int(time.time()),
                "next": next_url if next_url else "",
            }
            return redirect(url_for("auth.two_factor"))
        return _finish_login(user, next_url)
    return render_template("auth/login.html", form=form)


@bp.route("/2fa", methods=["GET", "POST"])
def two_factor():
    pending = session.get("pre2fa")
    user = db.session.get(User, pending["uid"]) if isinstance(pending, dict) else None
    if (
        user is None
        or time.time() - pending.get("ts", 0) > PRE2FA_MAX_AGE
        or pending.get("fp") != pw_fingerprint(user.password_hash)
        or not user.totp_enabled
        or (user.locked_until and user.locked_until > _now())
    ):
        session.pop("pre2fa", None)
        flash("Please log in again.", "danger")
        return redirect(url_for("auth.login"))

    form = TotpForm()
    if form.validate_on_submit():
        key = f"2fa:{user.id}"
        if ratelimit.too_many(key, limit=5, window_seconds=900):
            flash(THROTTLED, "danger")
            return render_template("auth/two_factor.html", form=form), 429
        step = totp.verify(user.totp_secret, form.code.data, user.totp_last_step)
        # atomic "spend the code": two parallel requests cannot both use it
        if step is not None and db.session.execute(
            update(User)
            .where(User.id == user.id,
                   db.or_(User.totp_last_step.is_(None), User.totp_last_step < step))
            .values(totp_last_step=step)
        ).rowcount != 1:
            step = None
        if step is None:
            flash("Invalid code.", "danger")
            return render_template("auth/two_factor.html", form=form)
        db.session.commit()
        ratelimit.clear(key)
        return _finish_login(user, pending.get("next"))
    return render_template("auth/two_factor.html", form=form)


# ------------------------------------------------------ confirm (GET shows, POST acts)
@bp.route("/confirm/<token>", methods=["GET", "POST"])
def confirm(token):
    # GET must never change state: mail scanners and link previewers open links by themselves
    form = ConfirmForm()
    data = read_token(token)
    user = db.session.get(User, data["uid"]) if data else None
    valid = (
        user is not None
        and not user.is_confirmed
        and data["ph"] == pw_fingerprint(user.password_hash)
    )
    if not valid:
        flash("The confirmation link is invalid or has expired. You can request a new one.", "danger")
        return redirect(url_for("auth.resend"))
    if form.validate_on_submit():
        if ratelimit.too_many(f"confirm:{user.id}", limit=5, window_seconds=900):
            flash(THROTTLED, "danger")
            return render_template("auth/confirm.html", form=form, token=token), 429
        if not user.check_password(form.password.data):
            flash("Incorrect password.", "danger")
            return render_template("auth/confirm.html", form=form, token=token)
        user.is_confirmed = True
        db.session.commit()
        flash("Account confirmed. You can log in now.", "info")
        return redirect(url_for("auth.login"))
    return render_template("auth/confirm.html", form=form, token=token)


@bp.route("/resend", methods=["GET", "POST"])
def resend():
    form = ResendForm()
    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        ip = client_ip()
        limited = ratelimit.too_many(f"resend:ip:{ip}", 5, 3600) or ratelimit.too_many(
            f"resend:email:{key_hash(email)}", 3, 3600
        )
        if not limited:
            user = User.query.filter_by(email=email).first()
            if user is not None and not user.is_confirmed:
                _send_confirmation(user)
        # identical answer for unknown, confirmed, unconfirmed and rate-limited emails
        flash("If that account needs confirmation, a new link is on its way.", "info")
        return redirect(url_for("auth.login"))
    return render_template("auth/resend.html", form=form)


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    current_user.session_version = User.session_version + 1
    db.session.commit()
    logout_user()
    session.clear()  # nothing (cart, coupon, tokens) stays behind for the next person
    return redirect(url_for("auth.login"))
