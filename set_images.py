import os

from app import create_app
from app.extensions import db
from app.models import Product

IMAGES = {
    "Wireless Mouse": "wireless-mouse.jpg",
    "Mechanical Keyboard": "mechanical-keyboard.webp",
    "Headphones": "headphones.jpg",
    "USB-C Cable 1m": "usb-c-cable.jpg",
    "Laptop Stand": "laptop-stand.jpg",
    "Webcam 1080p": "webcam.jpg",
}
FOLDER = os.path.join("app", "static", "img", "products")

app = create_app()
with app.app_context():
    for name, filename in IMAGES.items():
        product = Product.query.filter_by(name=name).first()
        if product is None:
            print(f"skip (no product): {name}")
        elif not os.path.isfile(os.path.join(FOLDER, filename)):
            print(f"skip (file missing): {filename}")
        else:
            product.image = filename
            print(f"ok: {name} -> {filename}")
    db.session.commit()