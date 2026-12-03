from prometheus_client import start_http_server
from waitress import serve

from create_db import initialize_db
from vulnerable_app import DB_PATH, app


if __name__ == "__main__":
    initialize_db(DB_PATH)
    start_http_server(9100)
    # Docker publica el puerto HTTP del contenedor solo en loopback.
    serve(app, host="0.0.0.0", port=8000,  # nosec B104
          url_scheme="https" if app.config["SESSION_COOKIE_SECURE"] else "http")


