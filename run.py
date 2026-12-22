import os

from app import create_app

app = create_app()

if __name__ == "__main__":
    # The Werkzeug debugger lets anyone who can reach the port run code on this machine.
    # It is OFF unless you explicitly ask for it, and never in production.
    debug = os.environ.get("APP_DEBUG") == "1" and os.environ.get("APP_ENV") != "production"
    app.run(host="127.0.0.1", port=5000, debug=debug)
    # Production: waitress-serve --listen=127.0.0.1:8000 run:app   (Windows)
    #             gunicorn -w 4 -b 127.0.0.1:8000 run:app          (Linux)
