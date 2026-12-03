import argparse
import os
import re
import sqlite3
from contextlib import closing
from getpass import getpass
from pathlib import Path

from dotenv import load_dotenv
from werkzeug.security import generate_password_hash


BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


def initialize_db(path):
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute('''CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL,
            password TEXT NOT NULL, role TEXT NOT NULL
        )''')
        conn.execute('CREATE UNIQUE INDEX IF NOT EXISTS users_by_name ON users(username)')
        conn.execute('''CREATE TABLE IF NOT EXISTS tasks (
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
            task TEXT NOT NULL, FOREIGN KEY (user_id) REFERENCES users (id)
        )''')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("username", nargs="?")
    parser.add_argument("--role", choices=("admin", "user"))
    args = parser.parse_args()
    path = os.getenv("DB_PATH", BASE_DIR / "database.db")
    initialize_db(path)
    if not args.username:
        return
    if not re.fullmatch(r"[A-Za-z0-9_]{1,50}", args.username):
        parser.error("Usa de 1 a 50 letras, números o guiones bajos.")
    password = getpass("Nueva contraseña: ")
    if not 14 <= len(password) <= 128 or password != getpass("Repite la contraseña: "):
        parser.error("Las contraseñas deben coincidir y tener entre 14 y 128 caracteres.")
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute(
            '''INSERT INTO users (username, password, role) VALUES (?, ?, ?)
               ON CONFLICT(username) DO UPDATE SET password = excluded.password,
               role = COALESCE(?, users.role)''',
            (args.username, generate_password_hash(password), args.role or "user", args.role),
        )


if __name__ == "__main__":
    main()
