import os
import re
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

os.environ["SECRET_KEY"] = os.urandom(32).hex()
os.environ["COOKIE_SECURE"] = "false"

import vulnerable_app as module
from create_db import initialize_db
from werkzeug.security import generate_password_hash


class SecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.password = "una clave de pruebas única"
        cls.safe_hash = generate_password_hash(cls.password)

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.db = Path(directory.name) / "test.db"
        initialize_db(self.db)
        self.enterContext(patch.object(module, "DB_PATH", self.db))
        self.enterContext(patch.object(module, "time", return_value=120))
        with closing(sqlite3.connect(self.db)) as conn, conn:
            conn.executemany("INSERT INTO users VALUES (?, ?, ?, ?)", [
                (1, "ana", self.safe_hash, "user"),
                (2, "admin", self.safe_hash, "admin"),
                (3, "legacy", "0" * 64, "user"),
            ])
            conn.execute("INSERT INTO tasks VALUES (1, 2, 'Tarea privada')")
        self.client = module.app.test_client()

    def token(self, route):
        page = self.client.get(route).get_data(as_text=True)
        return re.search(r'name="csrf_token" value="([^"]+)"', page)[1]

    def login(self, username="ana", password=None):
        return self.client.post("/login", data={
            "username": username, "password": password or self.password,
            "csrf_token": self.token("/login"),
        })

    def test_headers_and_cookie(self):
        response = self.client.get("/login")
        self.assertIn("frame-ancestors", response.headers["Content-Security-Policy"])
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertIn("HttpOnly", response.headers["Set-Cookie"])
        with patch.dict(module.app.config, SESSION_COOKIE_SECURE=True):
            response = module.app.test_client().get("/login", base_url="https://localhost")
            self.assertIn("Secure", response.headers["Set-Cookie"])
            self.assertIn("Strict-Transport-Security", response.headers)

    def test_csrf_and_private_task(self):
        self.assertEqual(self.login().status_code, 302)
        self.assertEqual(self.client.post("/add_task", data={"task": "tarea"}).status_code, 400)
        token = self.token("/dashboard")
        self.assertEqual(self.client.post("/delete_task/1", data={"csrf_token": token}).status_code, 404)
        self.assertEqual(self.client.get("/admin").status_code, 403)
        task = "Actividad <pendiente>"
        self.assertEqual(self.client.post("/add_task", data={"csrf_token": token, "task": task}).status_code, 302)
        self.assertIn("Actividad &lt;pendiente&gt;", self.client.get("/dashboard").get_data(as_text=True))

    def test_admin_login(self):
        self.assertEqual(self.login("admin").status_code, 302)
        self.assertEqual(self.client.get("/admin").status_code, 200)

    def test_legacy_password_requires_reset(self):
        self.assertEqual(self.login("legacy").status_code, 401)

    def test_login_rate_limit(self):
        for _ in range(10):
            self.assertEqual(self.login(password="contraseña incorrecta").status_code, 401)
        self.assertEqual(self.login().status_code, 429)

    def test_health(self):
        self.assertEqual(self.client.get("/healthz").status_code, 200)
