import hashlib
import sqlite3
import subprocess

from flask import Flask, request

app = Flask(__name__)
REPORTS = {"daily": "uptime", "disk": "df"}


@app.route("/user")
def user():
    name = request.args.get("name", "")
    db = sqlite3.connect("app.db")
    return str(db.execute("SELECT * FROM users WHERE name = '" + name + "'").fetchall())


@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    return subprocess.check_output("ping -c 1 " + host, shell=True)


@app.route("/report")
def report():
    command = REPORTS.get(request.args.get("kind"), "uptime")
    return subprocess.check_output(command, shell=True)


def store_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def cache_key(url):
    return hashlib.md5(url.encode(), usedforsecurity=False).hexdigest()


def count_rows(db):
    table = "users"
    return db.execute("SELECT COUNT(*) FROM " + table).fetchone()


if __name__ == "__main__":
    app.run(debug=True)
