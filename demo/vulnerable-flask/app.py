"""FlawX demo shop: a DELIBERATELY VULNERABLE Flask app. Never deploy it. See README.md.

Every bug here is planted on purpose and listed in expected-findings.json.
"""

import os
import pickle
import re
import sqlite3
import subprocess

import requests
from flask import Flask, jsonify, redirect, render_template, render_template_string, request
from flask_cors import CORS
from markupsafe import Markup

import config
from auth import auth_bp

HERE = os.path.dirname(os.path.abspath(__file__))
UPLOADS = os.path.join(HERE, "uploads")
DB_PATH = os.path.join(HERE, "shop.db")
os.makedirs(UPLOADS, exist_ok=True)

app = Flask(__name__)
app.config.from_object(config)
app.secret_key = "flawx-demo-fake-flask-secret"
app.register_blueprint(auth_bp)
CORS(app, supports_credentials=True)


def db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, name TEXT, bio TEXT)")
    return conn


class Profile:
    name = "demo"
    is_admin = False


PROFILE = Profile()


@app.route("/")
def index():
    return render_template("hello.html", name=request.args.get("name", "shopper"))


@app.route("/users/<user_id>")
def get_user(user_id):
    rows = db().execute(f"SELECT id, name FROM users WHERE id = {user_id}").fetchall()
    return jsonify(rows)


@app.route("/users/search")
def search_users():
    rows = db().execute("SELECT id, name FROM users WHERE name = ?", (request.args["q"],))
    return jsonify(rows.fetchall())


@app.route("/tools/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    return subprocess.check_output("ping -c 1 " + host, shell=True)


@app.route("/tools/calc", methods=["POST"])
def calc():
    return jsonify(result=eval(request.form["expr"]))


@app.route("/files")
def read_file():
    with open(os.path.join(UPLOADS, request.args["name"])) as fh:
        return fh.read()


@app.route("/upload", methods=["POST"])
def upload():
    f = request.files["file"]
    f.save(os.path.join(UPLOADS, f.filename))
    return jsonify(saved=True)


@app.route("/preview")
def preview():
    return requests.get(request.args["url"], timeout=5).text


@app.route("/go")
def go():
    return redirect(request.args.get("next", "/"))


@app.route("/greet")
def greet():
    return render_template_string("<h1>Hello " + request.args.get("name", "") + "</h1>")


@app.route("/hello")
def hello():
    return f"<h1>Hello {request.args.get('name', '')}</h1>"


@app.route("/bio")
def bio():
    return Markup(request.args.get("bio", ""))


@app.route("/search")
def search():
    pattern = re.compile(request.args.get("q", ""))
    return jsonify(match=bool(pattern.search("flawx demo shop")))


@app.route("/cart/import", methods=["POST"])
def import_cart():
    return jsonify(cart=pickle.loads(request.get_data()))


@app.route("/profile", methods=["PATCH"])
def update_profile():
    for key, value in request.get_json().items():
        setattr(PROFILE, key, value)
    return jsonify(name=PROFILE.name, is_admin=PROFILE.is_admin)


@app.route("/status")
def status():
    try:
        return jsonify(users=db().execute("SELECT count(*) FROM users").fetchone()[0])
    except Exception as exc:
        return jsonify(error=str(exc)), 500


if __name__ == "__main__":
    # Fixed to 127.0.0.1: the demo must never be reachable from the network.
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000")), debug=True)
