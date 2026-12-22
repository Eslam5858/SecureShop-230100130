import secrets
from datetime import timedelta

from flask import redirect, url_for, flash, request, session, render_template
from flask_login import login_required, current_user
from email_validator import validate_email, EmailNotValidError
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
from flask import current_app
from flask_wtf import FlaskForm
from wtforms import SubmitField
from sqlalchemy.exc import IntegrityError

from . import bp
from .service import normalize, validate_coupon, now_utc
from .. import ratelimit
from ..extensions import db
from ..mailer import send_email
from ..migrate import canonical_email
from ..models import Coupon, NewsletterSubscriber
from ..utils import client_ip, key_hash

COUPON_ERROR = "Invalid or expired coupon."
NEWS_SALT = "newsletter-confirm"
NEWS_MAX_AGE = 86400  # 24 hours


class NewsletterConfirmForm(FlaskForm):
    submit = SubmitField("Confirm subscription")


def _news_serializer():
    return URLSafeTimedSerializer(current_app.config["SECRET_KEY"])


@bp.route("/apply", methods=["POST"])
@login_required
def apply():
    # anti-guessing: 5 attempts per 5 minutes per user
    if ratelimit.too_many(f"coupon:{current_user.id}", limit=5, window_seconds=300):
        flash("Too many attempts. Try again later.", "danger")
        return redirect(url_for("cart.view_cart"))  # a plain redirect: browsers ignore a body on 3xx+429

    code = normalize(request.form.get("code"))
    if code and validate_coupon(code, current_user):
        session["coupon"] = code
        flash("Coupon applied.", "info")
    else:
        flash(COUPON_ERROR, "danger")
    return redirect(url_for("cart.view_cart"))


@bp.route("/remove", methods=["POST"])
def remove():
    session.pop("coupon", None)
    return redirect(url_for("cart.view_cart"))


@bp.route("/newsletter", methods=["POST"])
def newsletter():
    """Step 1: nothing is stored and no coupon exists yet. We only email a confirmation
    link to the address; whoever controls the mailbox can complete step 2."""
    ip = client_ip()
    if ratelimit.too_many(f"news:ip:{ip}", limit=3, window_seconds=3600):
        flash("Too many requests. Try again later.", "danger")
        return redirect(url_for("home"))

    raw = (request.form.get("email") or "").strip()[:255]
    try:
        email = validate_email(raw, check_deliverability=False).normalized.lower()
    except EmailNotValidError:
        email = None

    if email:
        canon = canonical_email(email)
        # per-mailbox cap: stops anyone using the form to mail-bomb a victim
        too_often = ratelimit.too_many(f"news:mail:{key_hash(canon)}", limit=2, window_seconds=86400)
        already = NewsletterSubscriber.query.filter_by(canonical=canon).first() is not None
        if not already and not too_often:
            token = _news_serializer().dumps({"e": email, "c": canon}, salt=NEWS_SALT)
            link = current_app.config["PUBLIC_URL"] + url_for("coupons.newsletter_confirm", token=token)
            send_email(
                email,
                "Confirm your SecureShop newsletter subscription",
                f"Open this link and press the confirm button (valid for 24 hours):\n\n{link}\n\n"
                "If you did not ask for this, ignore this email.",
            )

    # same response whether or not the email was valid / already subscribed / rate limited
    flash("If the email is valid, we sent you a confirmation link.", "info")
    return redirect(url_for("home"))


@bp.route("/newsletter/confirm/<token>", methods=["GET", "POST"])
def newsletter_confirm(token):
    """Step 2: GET only shows a button (scanners cannot trigger it); POST creates the
    subscriber and the one coupon for this mailbox."""
    try:
        data = _news_serializer().loads(token, salt=NEWS_SALT, max_age=NEWS_MAX_AGE)
        email, canon = data["e"], data["c"]
    except (BadSignature, SignatureExpired, KeyError, TypeError):
        flash("This confirmation link is invalid or has expired.", "danger")
        return redirect(url_for("home"))

    form = NewsletterConfirmForm()
    if not form.validate_on_submit():
        return render_template("coupons/newsletter_confirm.html", form=form, token=token)

    code = "NEWS-" + secrets.token_hex(6).upper()  # unpredictable
    try:
        db.session.add(NewsletterSubscriber(email=email, canonical=canon))
        db.session.flush()  # UNIQUE(canonical): a second alias/replay fails here
        db.session.add(
            Coupon(
                code=code,
                percent=10,
                max_uses=1,
                expires_at=now_utc() + timedelta(days=7),
                owner_email=email,
            )
        )
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        flash("This mailbox is already subscribed.", "info")
        return redirect(url_for("home"))

    send_email(
        email,
        "Your SecureShop 10% coupon",
        f"Thanks for subscribing! Your one-time 10% coupon: {code}\n"
        "It is valid for 7 days and works only for an account registered with this email.",
    )
    flash("Subscription confirmed. Your coupon was sent to your email.", "info")
    return redirect(url_for("home"))
