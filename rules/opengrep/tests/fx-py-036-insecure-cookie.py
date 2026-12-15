from flask import Flask, make_response

app = Flask(__name__)

# ruleid: fx-py-036-insecure-cookie
SESSION_COOKIE_SECURE = False

# ruleid: fx-py-036-insecure-cookie
app.config["SESSION_COOKIE_HTTPONLY"] = False


@app.route("/login")
def login():
    resp = make_response("ok")
    # ruleid: fx-py-036-insecure-cookie
    resp.set_cookie("session", "abc")
    # ruleid: fx-py-036-insecure-cookie
    resp.set_cookie("remember", "1", httponly=True)
    # ok: fx-py-036-insecure-cookie
    resp.set_cookie("sid", "abc", secure=True, httponly=True, samesite="Lax")
    # ok: fx-py-036-insecure-cookie
    resp.set_cookie("sid2", "abc", httponly=True, samesite="Strict", secure=True)
    return resp


# ok: fx-py-036-insecure-cookie
CSRF_COOKIE_SECURE = True

# ok: fx-py-036-insecure-cookie
FEATURE_FLAG = False


# --- aiohttp and Tornado (FX-110) ---
import tornado.web
from aiohttp import web


async def aio_login(request):
    resp = web.Response(text="ok")
    # ruleid: fx-py-036-insecure-cookie
    resp.set_cookie("sid", "abc")
    # ok: fx-py-036-insecure-cookie
    resp.set_cookie("sid", "abc", secure=True, httponly=True, samesite="Lax")
    return resp


class TornadoLogin(tornado.web.RequestHandler):
    def post(self):
        # ruleid: fx-py-036-insecure-cookie
        self.set_secure_cookie("user", "alice")
        # ruleid: fx-py-036-insecure-cookie
        self.set_cookie("theme", "dark")
        # ok: fx-py-036-insecure-cookie
        self.set_secure_cookie("user", "alice", secure=True, httponly=True)
