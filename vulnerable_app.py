import re
from time import time
import os
import sqlite3
from contextlib import closing
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask, abort, redirect, render_template_string, request, session, url_for
from flask_wtf.csrf import CSRFProtect
from prometheus_client import Counter
from werkzeug.security import check_password_hash, generate_password_hash

HTTP_REQUESTS = Counter("flask_http_requests", "Respuestas HTTP", ["status"])
PASSWORD_CHECK_HASH = generate_password_hash(os.urandom(32).hex())

#  clave persistente desde .env; nunca incluir secretos en el código.
BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")
SECRET_KEY = os.getenv("SECRET_KEY", "")
if len(SECRET_KEY) < 32:
    raise RuntimeError("Configura SECRET_KEY con al menos 32 caracteres en .env antes de iniciar Flask.")

app = Flask(__name__)
app.config.update(
    SECRET_KEY=SECRET_KEY,
    MAX_CONTENT_LENGTH=8192,
    SESSION_COOKIE_HTTPONLY=True,  #  restringe el acceso a la cookie desde JS.
    SESSION_COOKIE_SAMESITE="Lax",  #  mitigación complementaria de CSRF.
    SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "false").lower() == "true",
)

#  (CSRF): valida token de todos los formularios POST.
csrf = CSRFProtect(app)
DB_PATH = Path(os.getenv("DB_PATH", BASE_DIR / "database.db"))


def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


@app.after_request
def secure_response(response):
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), geolocation=(), microphone=()"
    response.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["Cache-Control"] = "no-store"
    if app.config["SESSION_COOKIE_SECURE"]:
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    if request.endpoint != "health":
        HTTP_REQUESTS.labels(str(response.status_code)).inc()
    return response


@app.get("/healthz")
def health():
    with closing(get_db_connection()) as conn:
        conn.execute("SELECT id FROM users LIMIT 1").fetchone()
    return "ok"


def reserve_login_attempt():
    # Cuenta intentos por IP en una ventana fija sin registrar contraseñas.
    window = int(time()) // 60
    with closing(get_db_connection()) as conn, conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS login_attempts (
            address TEXT PRIMARY KEY, window INTEGER NOT NULL, attempts INTEGER NOT NULL
        )""")
        conn.execute("DELETE FROM login_attempts WHERE window < ?", (window,))
        attempt, = conn.execute(
            """INSERT INTO login_attempts VALUES (?, ?, 1)
               ON CONFLICT(address) DO UPDATE SET attempts = attempts + 1
               RETURNING attempts""",
            (request.remote_addr or "unknown", window),
        ).fetchone()
    return attempt <= 10


def current_user():
    """(autorización): consulta el rol real en la BD."""
    user_id = session.get("user_id")
    if user_id is None:
        return None
    with closing(get_db_connection()) as conn:
        return conn.execute(
            "SELECT id, username, role FROM users WHERE id = ?", (user_id,)
        ).fetchone()


#  (XSS): Jinja2 escapa por defecto los valores {{ ... }}.
# No se usa |safe ni se concatena contenido de usuarios en el HTML.
LOGIN_HTML = """
<!doctype html>
<html lang="es">
<head><meta charset="utf-8"><title>SecureWeb - Login</title></head>
<body>
  <h1>Inicio de sesión</h1>
  {% if error %}<p role="alert">{{ error }}</p>{% endif %}
  <form action="{{ url_for('login') }}" method="post">
    <!-- CORRECCIÓN EVA2 (CSRF): token obligatorio -->
    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
    <label>Usuario:
      <input type="text" name="username" maxlength="50" required
             value="{{ username }}" autocomplete="username">
    </label><br>
    <label>Contraseña:
      <input type="password" name="password" maxlength="128" required
             autocomplete="current-password">
    </label><br>
    <button type="submit">Ingresar</button>
  </form>
</body>
</html>
"""

#  plantilla del dashboard, que faltaba en el archivo anterior.
DASHBOARD_HTML = """
<!doctype html>
<html lang="es">
<head><meta charset="utf-8"><title>SecureWeb - Tareas</title></head>
<body>
  <h1>Bienvenido, {{ user['username'] }}</h1>
  {% if error %}<p role="alert">{{ error }}</p>{% endif %}
  <form action="{{ url_for('add_task') }}" method="post">
    <!-- CORRECCIÓN EVA2 (CSRF): token para crear tareas -->
    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
    <label>Nueva tarea:
      <input type="text" name="task" maxlength="200" required>
    </label>
    <button type="submit">Agregar tarea</button>
  </form>
  <h2>Mis tareas</h2>
  <ul>
    {% for task in tasks %}
    <li>
      <!-- CORRECCIÓN EVA2 (XSS): mostrar como texto, sin |safe -->
      {{ task['task'] }}
      <!-- CORRECCIÓN EVA2 (CSRF): eliminar por POST con token -->
      <form action="{{ url_for('delete_task', task_id=task['id']) }}"
            method="post">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        <button type="submit">Eliminar</button>
      </form>
    </li>
    {% endfor %}
  </ul>
  {% if user['role'] == 'admin' %}
    <p><a href="{{ url_for('admin') }}">Panel de administración</a></p>
  {% endif %}
  <form action="{{ url_for('logout') }}" method="post">
    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
    <button type="submit">Cerrar sesión</button>
  </form>
</body>
</html>
"""


def render_dashboard(user, error=None, status=200):
    with closing(get_db_connection()) as conn:
        tasks = conn.execute(
            "SELECT id, task FROM tasks WHERE user_id = ? ORDER BY id DESC",
            (user["id"],),
        ).fetchall()
    return render_template_string(
        DASHBOARD_HTML, user=user, tasks=tasks, error=error
    ), status


@app.route("/")
def index():
    return redirect(url_for("dashboard" if current_user() else "login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template_string(LOGIN_HTML, error=None, username="")

    if not reserve_login_attempt():
        abort(429)

    #  valida los puntos de entrada username y password.
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")  # No modificar las contraseñas.
    if not re.fullmatch(r"[A-Za-z0-9_]{1,50}", username):
        return render_template_string(
            LOGIN_HTML,
            error="Usuario inválido: use 1 a 50 caracteres (letras, números o _).",
            username=username,
        ), 400
    if not (1 <= len(password) <= 128):
        return render_template_string(
            LOGIN_HTML, error="La contraseña no tiene una longitud válida.",
            username=username,
        ), 400

    #  (SQL Injection): siempre consultas parametrizadas.
    with closing(get_db_connection()) as conn:
        user = conn.execute(
            "SELECT id, password FROM users WHERE username = ?", (username,)
        ).fetchone()
    stored_hash = user["password"] if user else ""
    usable_hash = stored_hash.startswith("scrypt:")
    valid = check_password_hash(stored_hash if usable_hash else PASSWORD_CHECK_HASH, password)
    if user is None or not usable_hash or not valid:
        return render_template_string(
            LOGIN_HTML, error="Credenciales inválidas.", username=username
        ), 401

    #  no conservar datos de sesión anteriores al login.
    session.clear()
    session["user_id"] = user["id"]
    return redirect(url_for("dashboard"))


@app.route("/dashboard")
def dashboard():
    user = current_user()
    if user is None:
        return redirect(url_for("login"))
    return render_dashboard(user)


@app.route("/add_task", methods=["POST"])
def add_task():
    user = current_user()
    if user is None:
        return redirect(url_for("login"))

    #  (validación): tercer punto de entrada (task).
    task = request.form.get("task", "").strip()
    if not (1 <= len(task) <= 200):
        return render_dashboard(
            user, "La tarea debe tener entre 1 y 200 caracteres.", 400
        )

    with closing(get_db_connection()) as conn:
        conn.execute(
            "INSERT INTO tasks (user_id, task) VALUES (?, ?)",
            (user["id"], task),
        )
        conn.commit()
    return redirect(url_for("dashboard"))


@app.route("/delete_task/<int:task_id>", methods=["POST"])
def delete_task(task_id):
    user = current_user()
    if user is None:
        return redirect(url_for("login"))

    #  (CSRF): eliminación mediante POST protegido por CSRFProtect.
    #  (autorización): únicamente las tareas del propietario.
    with closing(get_db_connection()) as conn:
        result = conn.execute(
            "DELETE FROM tasks WHERE id = ? AND user_id = ?",
            (task_id, user["id"]),
        )
        conn.commit()
    if result.rowcount == 0:
        abort(404)
    return redirect(url_for("dashboard"))


@app.route("/admin")
def admin():
    user = current_user()
    if user is None:
        return redirect(url_for("login"))
    #  (RBAC): autenticado no significa administrador.
    if user["role"] != "admin":
        abort(403)
    return "Bienvenido al panel de administración."


@app.route("/logout", methods=["POST"])
def logout():
    #  (CSRF): el cierre de sesión requiere POST con token.
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    #  este bloque FALTABA; permite iniciar con python vulnerable_app.py.
    # Usar HTTPS y COOKIE_SECURE=true en despliegues reales.
    app.run(host="127.0.0.1", port=5000, debug=False)
