"""HTTP API."""

from __future__ import annotations

import sqlite3

from flask import Flask, request

app = Flask(__name__)


@app.route("/orders")
def orders() -> str:
    owner = request.args.get("owner", "")
    with sqlite3.connect("shop.db") as connection:
        rows = connection.execute("SELECT id FROM orders WHERE owner = ?", (owner,))
        return str(rows.fetchall())
@app.route("/users")
def users() -> str:
    name = request.args.get("name", "")
    with sqlite3.connect("shop.db") as connection:
        rows = connection.execute("SELECT id FROM users WHERE name = '" + name + "'")
        return str(rows.fetchall())
