from flask import render_template, redirect, url_for, flash, request, session, abort
from flask_login import current_user

from . import bp
from ..coupons.service import validate_coupon, discount_for
from ..extensions import db
from ..models import Product

MAX_QTY_PER_ITEM = 10


def get_cart():
    cart = session.get("cart", {})
    return cart if isinstance(cart, dict) else {}


def parse_qty(raw):
    try:
        qty = int(raw)
    except (TypeError, ValueError):
        return None
    if qty < 1 or qty > MAX_QTY_PER_ITEM:
        return None
    return qty


def cart_lines():
    """Build cart lines using prices from the DATABASE, never from the client."""
    lines, total = [], 0
    cart = get_cart()
    for pid_str, qty in list(cart.items()):
        product = db.session.get(Product, int(pid_str)) if pid_str.isdigit() else None
        if product is None or not product.is_active:
            cart.pop(pid_str, None)
            continue
        subtotal = product.price * qty
        total += subtotal
        lines.append({"product": product, "qty": qty, "subtotal": subtotal})
    session["cart"] = cart
    return lines, total


def cart_summary():
    """Lines + totals; the coupon is re-validated on every view."""
    lines, total = cart_lines()
    coupon, discount = None, 0
    code = session.get("coupon")
    if code and lines:
        coupon = validate_coupon(code, current_user)
        if coupon is None:
            session.pop("coupon", None)
        else:
            discount = discount_for(total, coupon)
    elif code:
        session.pop("coupon", None)
    return lines, total, coupon, discount, total - discount


@bp.route("/")
def view_cart():
    lines, total, coupon, discount, final = cart_summary()
    return render_template(
        "cart/cart.html",
        lines=lines, total=total, coupon=coupon, discount=discount, final=final,
    )


@bp.route("/add/<int:product_id>", methods=["POST"])
def add(product_id):
    product = db.session.get(Product, product_id)
    if product is None or not product.is_active:
        abort(404)
    qty = parse_qty(request.form.get("qty", 1))
    if qty is None:
        flash(f"Quantity must be a whole number between 1 and {MAX_QTY_PER_ITEM}.", "danger")
        return redirect(url_for("catalog.product_detail", product_id=product_id))

    cart = get_cart()
    new_qty = cart.get(str(product_id), 0) + qty
    if new_qty > min(product.stock, MAX_QTY_PER_ITEM):
        flash("Requested quantity is not available.", "danger")
        return redirect(url_for("catalog.product_detail", product_id=product_id))
    cart[str(product_id)] = new_qty
    session["cart"] = cart
    flash("Added to cart.", "info")
    return redirect(url_for("cart.view_cart"))


@bp.route("/update/<int:product_id>", methods=["POST"])
def update(product_id):
    cart = get_cart()
    key = str(product_id)
    if key not in cart:
        abort(404)
    product = db.session.get(Product, product_id)
    qty = parse_qty(request.form.get("qty"))
    if qty is None or product is None or qty > product.stock:
        flash("Invalid quantity.", "danger")
        return redirect(url_for("cart.view_cart"))
    cart[key] = qty
    session["cart"] = cart
    return redirect(url_for("cart.view_cart"))


@bp.route("/remove/<int:product_id>", methods=["POST"])
def remove(product_id):
    cart = get_cart()
    cart.pop(str(product_id), None)
    session["cart"] = cart
    return redirect(url_for("cart.view_cart"))