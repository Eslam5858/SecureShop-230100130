from datetime import datetime, timezone

from flask import Flask, render_template, session
from werkzeug.middleware.proxy_fix import ProxyFix

from .config import Config, validate_config
from .extensions import db, login_manager, csrf
from .security import init_security


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)
    validate_config(app)  # refuses to start with a missing/weak SECRET_KEY

    n = app.config["TRUSTED_PROXY_COUNT"]
    if n > 0:  # only trust X-Forwarded-* when we are told how many proxies there are
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=n, x_proto=n, x_host=n)

    from . import ratelimit

    ratelimit.init_limiter(app.config.get("REDIS_URL"), app.config.get("REDIS_CLIENT"))

    db.init_app(app)
    csrf.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = "auth.login"
    init_security(app)

    from . import models
    from .admin import audit  # noqa: F401  (registers the AuditLog table)
    from .auth import bp as auth_bp
    from .catalog import bp as catalog_bp
    from .cart import bp as cart_bp
    from .coupons import bp as coupons_bp
    from .orders import bp as orders_bp
    from .account import bp as account_bp
    from .admin import bp as admin_bp
    app.register_blueprint(auth_bp)
    app.register_blueprint(catalog_bp)
    app.register_blueprint(cart_bp)
    app.register_blueprint(coupons_bp)
    app.register_blueprint(orders_bp)
    app.register_blueprint(account_bp)
    app.register_blueprint(admin_bp)

    from .utils import session_tag

    @login_manager.user_loader
    def load_user(user_id):
        user = db.session.get(models.User, int(user_id))
        if user is None:
            return None
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        # only an ADMIN lock ends an open session (wrong passwords never set locked_until)
        if user.locked_until and user.locked_until > now:
            return None
        # password changed since this session was created -> session is dead
        if session.get("pwfp") != session_tag(user):
            return None
        return user

    @app.context_processor
    def inject_cart_count():
        cart = session.get("cart", {})
        count = 0
        if isinstance(cart, dict):
            for qty in cart.values():
                if isinstance(qty, int):
                    count += qty
        return {"cart_count": count}

    with app.app_context():
        db.create_all()
        from .migrate import upgrade_schema

        upgrade_schema()
        seed_products(models)

    @app.route("/")
    def home():
        latest = (
            models.Product.query.filter_by(is_active=True)
            .order_by(models.Product.id.desc())
            .limit(4)
            .all()
        )
        return render_template("home.html", latest=latest)

    return app


def seed_products(models):
    if models.Product.query.first() is not None:
        return
    samples = [
        ("Wireless Mouse", "Ergonomic 2.4GHz wireless mouse.", 29900, 25),
        ("Mechanical Keyboard", "Blue switches, full size.", 89900, 10),
        ("USB-C Cable 1m", "Fast charging braided cable.", 9900, 100),
        ("Laptop Stand", "Adjustable aluminum stand.", 45000, 15),
        ("Webcam 1080p", "Full HD webcam with microphone.", 65000, 8),
        ("Headphones", "Over-ear noise isolating headphones.", 120000, 12),
    ]
    for name, desc, price, stock in samples:
        models.db.session.add(
            models.Product(name=name, description=desc, price=price, stock=stock)
        )
    models.db.session.commit()
