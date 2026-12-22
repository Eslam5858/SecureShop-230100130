import hmac
import secrets

from flask import render_template, redirect, url_for, flash, request, session
from flask_login import login_required, current_user
from sqlalchemy import update
from sqlalchemy.exc import IntegrityError

from . import bp
from ..cart.routes import cart_summary
from ..extensions import db
from ..models import Product, User, Coupon, CouponRedemption, Order, OrderItem, CheckoutToken


class CheckoutError(Exception):
    pass


@bp.route("/checkout", methods=["GET"])
@login_required
def checkout():
    lines, total, coupon, discount, final = cart_summary()
    if not lines:
        flash("Your cart is empty.", "danger")
        return redirect(url_for("cart.view_cart"))
    token = secrets.token_urlsafe(24)
    session["checkout_token"] = token  # one-time: spent for good in the DB at purchase
    return render_template(
        "orders/checkout.html",
        lines=lines, total=total, coupon=coupon, discount=discount, final=final,
        token=token,
    )


@bp.route("/checkout", methods=["POST"])
@login_required
def place_order():
    # one-time token: stops double-submit / replay of the same request
    expected = session.pop("checkout_token", None)
    given = request.form.get("token", "")
    if not expected or not hmac.compare_digest(expected, given) or len(given) > 64:
        flash("Checkout session expired. Please review your cart and try again.", "danger")
        return redirect(url_for("cart.view_cart"))

    # everything below is recomputed on the server: prices, stock, coupon
    lines, total, coupon, discount, final = cart_summary()
    if not lines:
        flash("Your cart is empty.", "danger")
        return redirect(url_for("cart.view_cart"))

    try:
        # 0) spend the token: UNIQUE(token) means a replayed/old cookie can never buy twice,
        #    and it is rolled back together with everything else if the purchase fails
        db.session.add(CheckoutToken(token=given, user_id=current_user.id))
        db.session.flush()

        # 1) stock: atomic conditional decrement (no oversell under concurrency)
        for line in lines:
            res = db.session.execute(
                update(Product)
                .where(
                    Product.id == line["product"].id,
                    Product.is_active.is_(True),
                    Product.stock >= line["qty"],
                )
                .values(stock=Product.stock - line["qty"])
                .execution_options(synchronize_session=False)
            )
            if res.rowcount != 1:
                raise CheckoutError("stock")

        # 2) coupon: atomic use-count + unique (coupon,user) redemption row
        if coupon is not None:
            res = db.session.execute(
                update(Coupon)
                .where(
                    Coupon.id == coupon.id,
                    Coupon.is_active.is_(True),
                    Coupon.used_count < Coupon.max_uses,
                )
                .values(used_count=Coupon.used_count + 1)
                .execution_options(synchronize_session=False)
            )
            if res.rowcount != 1:
                raise CheckoutError("coupon")
            db.session.add(CouponRedemption(coupon_id=coupon.id, user_id=current_user.id))
            db.session.flush()  # triggers the UNIQUE constraint now

        # 3) payment: atomic conditional debit (balance can never go negative)
        res = db.session.execute(
            update(User)
            .where(User.id == current_user.id, User.store_credit >= final)
            .values(store_credit=User.store_credit - final)
            .execution_options(synchronize_session=False)
        )
        if res.rowcount != 1:
            raise CheckoutError("credit")

        # 4) the order itself, with price snapshots
        order = Order(
            user_id=current_user.id,
            subtotal=total,
            discount=discount,
            total=final,
            coupon_code=coupon.code if coupon else None,
        )
        db.session.add(order)
        db.session.flush()
        for line in lines:
            db.session.add(
                OrderItem(
                    order_id=order.id,
                    product_id=line["product"].id,
                    name=line["product"].name,
                    unit_price=line["product"].price,
                    qty=line["qty"],
                )
            )
        db.session.commit()  # all-or-nothing
    except (CheckoutError, IntegrityError) as exc:
        db.session.rollback()
        if isinstance(exc, CheckoutError) and str(exc) == "credit":
            flash("Insufficient store credit.", "danger")
        else:
            flash("Could not complete your order. Please review your cart.", "danger")
        return redirect(url_for("cart.view_cart"))

    session.pop("cart", None)
    session.pop("coupon", None)
    flash("Order placed successfully.", "info")
    return redirect(url_for("orders.order_detail", ref=order.public_id))


@bp.route("/orders")
@login_required
def order_list():
    orders = (
        Order.query.filter_by(user_id=current_user.id)
        .order_by(Order.id.desc())
        .all()
    )
    return render_template("orders/list.html", orders=orders)


@bp.route("/orders/<ref>")
@login_required
def order_detail(ref):
    # IDOR protection: the order must belong to the logged-in user, else 404
    order = Order.query.filter_by(public_id=ref, user_id=current_user.id).first_or_404()
    return render_template("orders/detail.html", order=order)