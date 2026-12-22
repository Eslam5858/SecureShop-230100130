import secrets
from datetime import datetime, timedelta, timezone
from decimal import Decimal

from flask import render_template, redirect, url_for, flash, request, abort, session, current_app
from flask_login import current_user
from sqlalchemy import func, update

from . import bp
from .audit import AuditLog
from .forms import ProductForm, CouponForm, TotpSetupForm
from .. import ratelimit, totp
from ..extensions import db
from ..models import User, Product, Coupon, Order, CreditLedger

LOCK_FOREVER_DAYS = 36500


def now_utc():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def audit(action, target, detail=""):
    # added to the same transaction as the action itself
    db.session.add(
        AuditLog(
            admin_id=current_user.id,
            action=action,
            target=str(target)[:120],
            detail=str(detail)[:255],
        )
    )


def to_piastres(value):
    return int((Decimal(value) * 100).to_integral_value())


def get_or_404(model, obj_id):
    obj = db.session.get(model, obj_id)
    if obj is None:
        abort(404)
    return obj


# ---------------- dashboard ----------------
@bp.route("/")
def dashboard():
    stats = {
        "users": db.session.query(func.count(User.id)).scalar(),
        "orders": db.session.query(func.count(Order.id)).scalar(),
        "revenue": db.session.query(func.coalesce(func.sum(Order.total), 0)).scalar(),
        "low_stock": Product.query.filter(
            Product.is_active.is_(True), Product.stock <= 3
        ).count(),
    }
    recent = (
        db.session.query(Order, User.email)
        .join(User, User.id == Order.user_id)
        .order_by(Order.id.desc())
        .limit(5)
        .all()
    )
    return render_template("admin/dashboard.html", stats=stats, recent=recent)


# ---------------- users ----------------
@bp.route("/users")
def users():
    all_users = User.query.order_by(User.id).all()
    return render_template("admin/users.html", users=all_users, now=now_utc())


def _reauthenticate():
    """Sensitive actions need the admin's CURRENT password (and a fresh TOTP code)."""
    key = f"reauth:{current_user.id}"
    if ratelimit.too_many(key, limit=5, window_seconds=900):
        return "Too many attempts. Try again later."
    if not current_user.check_password(request.form.get("password", "")):
        return "Password is incorrect."
    if current_user.totp_enabled:
        step = totp.verify(
            current_user.totp_secret, request.form.get("totp", ""), current_user.totp_last_step
        )
        if step is None:
            return "Authenticator code is invalid."
        current_user.totp_last_step = step
    ratelimit.clear(key)
    return None


@bp.route("/users/<int:user_id>/credit", methods=["POST"])
def adjust_credit(user_id):
    cfg = current_app.config
    max_req = cfg["ADMIN_CREDIT_MAX_PER_REQUEST_EGP"]
    max_day = cfg["ADMIN_CREDIT_MAX_PER_DAY_EGP"]
    max_hour_count = cfg["ADMIN_CREDIT_MAX_PER_HOUR_COUNT"]

    user = get_or_404(User, user_id)
    if user.id == current_user.id:
        flash("You cannot change your own credit.", "danger")
        return redirect(url_for("admin.users"))

    try:
        amount = int(request.form.get("amount", ""))
    except ValueError:
        amount = 0
    if amount == 0 or abs(amount) > max_req:
        flash(f"Enter a whole number between -{max_req} and {max_req}.", "danger")
        return redirect(url_for("admin.users"))

    # take the database write lock BEFORE reading the totals: parallel requests now
    # wait for each other, so the caps (and the TOTP code) cannot be raced
    db.session.execute(
        update(User).where(User.id == current_user.id)
        .values(session_version=User.session_version)
        .execution_options(synchronize_session=False)
    )
    db.session.refresh(current_user._get_current_object())
    actor = f"admin:{current_user.id}"
    since_day = now_utc() - timedelta(days=1)
    since_hour = now_utc() - timedelta(hours=1)
    day_total = (
        db.session.query(func.coalesce(func.sum(func.abs(CreditLedger.delta)), 0))
        .filter(CreditLedger.actor == actor, CreditLedger.created_at >= since_day)
        .scalar()
    )
    hour_count = (
        db.session.query(func.count(CreditLedger.id))
        .filter(CreditLedger.actor == actor, CreditLedger.created_at >= since_hour)
        .scalar()
    )
    if hour_count >= max_hour_count or day_total + abs(amount) * 100 > max_day * 100:
        audit("credit_adjust_denied", user.email, f"{amount:+d} EGP (limit)")
        db.session.commit()
        flash("Daily/hourly credit limit reached.", "danger")
        return redirect(url_for("admin.users"))

    error = _reauthenticate()
    if error:
        db.session.commit()  # persists the consumed totp step / nothing else
        flash(error, "danger")
        return redirect(url_for("admin.users"))

    delta = amount * 100
    res = db.session.execute(
        update(User)
        .where(User.id == user.id, User.store_credit + delta >= 0)
        .values(store_credit=User.store_credit + delta)
        .execution_options(synchronize_session=False)
    )
    if res.rowcount != 1:
        db.session.rollback()
        flash("Balance cannot go below zero.", "danger")
        return redirect(url_for("admin.users"))

    db.session.add(CreditLedger(user_id=user.id, delta=delta, actor=actor, reason="admin panel"))
    audit("credit_adjust", user.email, f"{amount:+d} EGP")
    db.session.commit()
    flash("Credit updated.", "info")
    return redirect(url_for("admin.users"))


@bp.route("/users/<int:user_id>/lock", methods=["POST"])
def lock_user(user_id):
    user = get_or_404(User, user_id)
    if user.id == current_user.id or user.is_admin:
        flash("Admin accounts cannot be locked here.", "danger")
        return redirect(url_for("admin.users"))
    user.locked_until = now_utc() + timedelta(days=LOCK_FOREVER_DAYS)
    audit("user_lock", user.email)
    db.session.commit()
    flash("Account locked.", "info")
    return redirect(url_for("admin.users"))


@bp.route("/users/<int:user_id>/unlock", methods=["POST"])
def unlock_user(user_id):
    user = get_or_404(User, user_id)
    user.locked_until = None
    user.failed_logins = 0
    audit("user_unlock", user.email)
    db.session.commit()
    flash("Account unlocked.", "info")
    return redirect(url_for("admin.users"))


# ---------------- products ----------------
@bp.route("/products")
def products():
    items = Product.query.order_by(Product.id).all()
    return render_template("admin/products.html", products=items)


@bp.route("/products/new", methods=["GET", "POST"])
def product_new():
    form = ProductForm()
    if form.validate_on_submit():
        product = Product(
            name=form.name.data.strip(),
            description=(form.description.data or "").strip(),
            price=to_piastres(form.price.data),
            stock=form.stock.data,
            is_active=form.is_active.data,
        )
        db.session.add(product)
        db.session.flush()
        audit("product_create", product.name, f"id={product.id}")
        db.session.commit()
        flash("Product created.", "info")
        return redirect(url_for("admin.products"))
    return render_template("admin/product_form.html", form=form, title="New product")


@bp.route("/products/<int:product_id>/edit", methods=["GET", "POST"])
def product_edit(product_id):
    product = get_or_404(Product, product_id)
    form = ProductForm(
        data={
            "name": product.name,
            "description": product.description,
            "price": (Decimal(product.price) / 100).quantize(Decimal("0.01")),
            "stock": product.stock,
            "is_active": product.is_active,
        }
    )
    if form.validate_on_submit():
        # explicit assignment: only these fields can change (no mass assignment)
        product.name = form.name.data.strip()
        product.description = (form.description.data or "").strip()
        product.price = to_piastres(form.price.data)
        product.stock = form.stock.data
        product.is_active = form.is_active.data
        audit("product_update", product.name, f"id={product.id}")
        db.session.commit()
        flash("Product updated.", "info")
        return redirect(url_for("admin.products"))
    return render_template("admin/product_form.html", form=form, title=f"Edit: {product.name}")


# ---------------- coupons ----------------
@bp.route("/coupons", methods=["GET", "POST"])
def coupons():
    form = CouponForm()
    if form.validate_on_submit():
        code = (form.code.data or "").strip().upper() or "ADM-" + secrets.token_hex(4).upper()
        if Coupon.query.filter_by(code=code).first():
            flash("That code already exists.", "danger")
        else:
            owner = (form.owner_email.data or "").strip().lower() or None
            db.session.add(
                Coupon(
                    code=code,
                    percent=form.percent.data,
                    max_uses=form.max_uses.data,
                    expires_at=now_utc() + timedelta(days=form.days.data),
                    owner_email=owner,
                )
            )
            audit("coupon_create", code, f"{form.percent.data}% x{form.max_uses.data}")
            db.session.commit()
            flash(f"Coupon {code} created.", "info")
            return redirect(url_for("admin.coupons"))
    items = Coupon.query.order_by(Coupon.id.desc()).all()
    return render_template("admin/coupons.html", form=form, coupons=items, now=now_utc())


@bp.route("/coupons/<int:coupon_id>/toggle", methods=["POST"])
def coupon_toggle(coupon_id):
    coupon = get_or_404(Coupon, coupon_id)
    coupon.is_active = not coupon.is_active
    audit("coupon_toggle", coupon.code, "active" if coupon.is_active else "disabled")
    db.session.commit()
    return redirect(url_for("admin.coupons"))


# ---------------- audit log ----------------
@bp.route("/audit")
def audit_log():
    rows = (
        db.session.query(AuditLog, User.email)
        .join(User, User.id == AuditLog.admin_id)
        .order_by(AuditLog.id.desc())
        .limit(100)
        .all()
    )
    return render_template("admin/audit.html", rows=rows)


# ---------------- admin two-factor set-up ----------------
@bp.route("/security/totp", methods=["GET", "POST"])
def totp_setup():
    if current_user.totp_enabled:
        return render_template("admin/totp_setup.html", enabled=True, form=None)

    form = TotpSetupForm()
    if request.method == "GET" or not current_user.totp_secret:
        # a fresh secret each time the page is opened until it is confirmed
        current_user.totp_secret = totp.new_secret()
        db.session.commit()
    if form.validate_on_submit():
        key = f"totpsetup:{current_user.id}"
        if ratelimit.too_many(key, limit=5, window_seconds=900):
            flash("Too many attempts. Try again later.", "danger")
        elif not current_user.check_password(form.password.data):
            flash("Password is incorrect.", "danger")
        else:
            step = totp.verify(current_user.totp_secret or "", form.code.data)
            if step is None:
                flash("Invalid code. Check the time on your phone and try again.", "danger")
            else:
                current_user.totp_enabled = True
                current_user.totp_last_step = step
                audit("totp_enabled", current_user.email)
                db.session.commit()
                session["mfa_ok"] = True
                flash("Two-step verification is now on.", "info")
                return redirect(url_for("admin.dashboard"))
    secret = current_user.totp_secret or ""
    return render_template(
        "admin/totp_setup.html",
        enabled=False,
        form=form,
        secret=totp.group(secret),
        uri=totp.provisioning_uri(secret, current_user.email) if secret else "",
    )
