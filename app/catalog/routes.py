from flask import render_template, request, abort

from . import bp
from ..extensions import db
from ..models import Product

PER_PAGE = 12


@bp.route("/")
def product_list():
    q = request.args.get("q", "", type=str).strip()[:100]
    page = request.args.get("page", 1, type=int)
    if page < 1:
        page = 1

    query = Product.query.filter_by(is_active=True)
    if q:
        # parameterized by the ORM; autoescape makes a typed % or _ match literally
        query = query.filter(
            db.or_(
                Product.name.icontains(q, autoescape=True),
                Product.description.icontains(q, autoescape=True),
            )
        )
    pagination = query.order_by(Product.id).paginate(
        page=page, per_page=PER_PAGE, error_out=False
    )
    return render_template(
        "catalog/list.html", products=pagination.items, pagination=pagination, q=q
    )


@bp.route("/<int:product_id>")
def product_detail(product_id):
    product = db.session.get(Product, product_id)
    if product is None or not product.is_active:
        abort(404)
    return render_template("catalog/detail.html", product=product)
