"""DELIBERATELY VULNERABLE demo app. Run it only on your own machine. It binds to 127.0.0.1."""
import sqlite3
from html import escape

from flask import Flask, jsonify, make_response, redirect, request

app = Flask(__name__)
db = sqlite3.connect(":memory:", check_same_thread=False)
db.executescript("""CREATE TABLE products(id INTEGER, name TEXT); INSERT INTO products VALUES (1,'Lamp'),(2,'Desk');
CREATE TABLE orders(id INTEGER, owner TEXT, item TEXT); INSERT INTO orders VALUES (1,'alice','Lamp'),(2,'bob','Desk');""")
TOKENS = {"Bearer alice-demo-token": "alice", "Bearer bob-demo-token": "bob"}


def user():
    return TOKENS.get(request.headers.get("Authorization"))


@app.get("/")
def home():
    r = make_response('<a href="/product?id=1">Product</a> <a href="/product-safe?id=1">Safe</a>'
                      '<form action="/search"><input name="q"></form><a href="/logout">Log out</a>')
    r.set_cookie("session", "demo-session-value")
    return r


@app.get("/product")
def product():  # BUG: SQL injection
    rows = db.execute("SELECT name FROM products WHERE id=" + request.args.get("id", "1")).fetchall()
    return jsonify(rows)


@app.get("/product-safe")
def product_safe():
    return jsonify(db.execute("SELECT name FROM products WHERE id=?", (request.args.get("id"),)).fetchall())


@app.get("/search")
def search():  # BUG: reflected XSS (no built-in Semgrep rule covers this one)
    return f"<p>Results for {request.args.get('q', '')}</p>"


@app.get("/search-safe")
def search_safe():
    return f"<p>Results for {escape(request.args.get('q', ''))}</p>"


@app.get("/go")
def go():  # BUG: open redirect
    return redirect(request.args.get("next", "/"))


@app.get("/api/orders/<int:oid>")
def order(oid):  # BUG: checks login, but not who owns the order
    if not user():
        return jsonify(error="login required"), 401
    row = db.execute("SELECT id, owner, item FROM orders WHERE id=?", (oid,)).fetchone()
    return jsonify(row) if row else (jsonify(error="not found"), 404)


@app.get("/api/orders-safe/<int:oid>")
def order_safe(oid):
    row = db.execute("SELECT id, item FROM orders WHERE id=? AND owner=?", (oid, user())).fetchone()
    return jsonify(row) if row else (jsonify(error="not found"), 404)


@app.get("/logout")
def logout():
    return "logged out"


if __name__ == "__main__":
    app.run("127.0.0.1", 5055)
