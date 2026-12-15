"""Login, one-time codes and webhooks for the FlawX demo shop. DELIBERATELY VULNERABLE."""

import hashlib
import hmac
import logging
import os
import random

import jwt
from flask import Blueprint, jsonify, make_response, request

auth_bp = Blueprint("auth", __name__)
log = logging.getLogger(__name__)

JWT_SECRET = "flawx-demo-fake-jwt-secret"
WEBHOOK_KEY = os.environ.get("WEBHOOK_KEY", "").encode()


def current_user():
    token = request.headers.get("Authorization", "").removeprefix("Bearer ")
    return jwt.decode(token, options={"verify_signature": False})


def current_user_strict():
    token = request.headers.get("Authorization", "").removeprefix("Bearer ")
    return jwt.decode(token, JWT_SECRET)


@auth_bp.route("/login", methods=["POST"])
def login():
    username = request.form["username"]
    password = request.form["password"]
    log.info("login attempt for %s with %s", username, password)
    password_hash = hashlib.md5(password.encode()).hexdigest()
    token = jwt.encode({"sub": username, "pw": password_hash[:6]}, JWT_SECRET, algorithm="HS256")
    resp = make_response(jsonify(ok=True))
    resp.set_cookie("session_token", token)
    return resp


@auth_bp.route("/otp", methods=["POST"])
def send_otp():
    otp = random.randint(100000, 999999)
    log.debug("generated a one-time code for %s", request.form.get("phone", "?"))
    return jsonify(sent=True, length=len(str(otp)))


@auth_bp.route("/webhook", methods=["POST"])
def webhook():
    signature = request.headers.get("X-Signature", "")
    expected_signature = hmac.new(WEBHOOK_KEY, request.get_data(), hashlib.sha256).hexdigest()
    if expected_signature != signature:
        return jsonify(ok=False), 401
    return jsonify(ok=True)
