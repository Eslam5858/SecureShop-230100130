from conftest import login, make_user, post


def add(c):
    post(c, "/cart/add/1", form_path="/products/1", qty="1")


def cart(c):
    return c.get("/cart/").get_data(as_text=True)


def test_logout_empties_cart(app):
    make_user(app, email="one@example.com")
    make_user(app, email="two@example.com")
    c = app.test_client()
    login(c, email="one@example.com")
    add(c)
    post(c, "/auth/logout", form_path="/cart/")
    assert "Your cart is empty" in cart(c)
    login(c, email="two@example.com")
    assert "Your cart is empty" in cart(c)


def test_switching_account_without_logout_empties_cart(app):
    make_user(app, email="one@example.com")
    make_user(app, email="two@example.com")
    c = app.test_client()
    login(c, email="one@example.com")
    add(c)
    login(c, email="two@example.com")
    assert "Your cart is empty" in cart(c)


def test_guest_cart_survives_login(app):
    make_user(app, email="one@example.com")
    c = app.test_client()
    add(c)
    login(c, email="one@example.com")
    assert "Your cart is empty" not in cart(c)
