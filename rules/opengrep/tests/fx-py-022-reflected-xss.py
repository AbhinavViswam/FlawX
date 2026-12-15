from django.http import HttpResponse
from flask import Flask, escape, jsonify, make_response, render_template, request

app = Flask(__name__)


@app.route("/hello")
def hello():
    name = request.args.get("name", "")
    # ruleid: fx-py-022-reflected-xss
    return f"<h1>Hello {name}</h1>"


@app.route("/echo")
def echo():
    # ruleid: fx-py-022-reflected-xss
    return make_response("<p>" + request.form["msg"] + "</p>")


def django_view(request):
    q = request.GET.get("q", "")
    # ruleid: fx-py-022-reflected-xss
    return HttpResponse("Results for " + q)


@app.route("/ok1")
def ok1():
    # ok: fx-py-022-reflected-xss
    return f"<h1>Hello {escape(request.args.get('name', ''))}</h1>"


@app.route("/ok2")
def ok2():
    # ok: fx-py-022-reflected-xss
    return render_template("hello.html", name=request.args.get("name"))


@app.route("/ok3")
def ok3():
    # ok: fx-py-022-reflected-xss
    return jsonify(q=request.args.get("q"))


# --- aiohttp and Tornado input styles (FX-111) ---
import tornado.escape
import tornado.web
from aiohttp import web


async def aio_hello(request):
    name = request.query.get("name", "")
    # ruleid: fx-py-022-reflected-xss
    return web.Response(text=f"<h1>Hello {name}</h1>", content_type="text/html")


async def aio_plain(request):
    name = request.query.get("name", "")
    # ok: fx-py-022-reflected-xss
    return web.Response(text=f"Hello {name}")


class TornadoHello(tornado.web.RequestHandler):
    def get(self):
        name = self.get_argument("name")
        # ruleid: fx-py-022-reflected-xss
        self.write("<h1>Hello " + name + "</h1>")

    def post(self):
        name = self.get_argument("name")
        # ok: fx-py-022-reflected-xss
        self.write({"greeting": name})

    def put(self):
        name = self.get_argument("name")
        # ok: fx-py-022-reflected-xss
        self.write("<h1>Hello " + tornado.escape.xhtml_escape(name) + "</h1>")


class AppBaseHandler(tornado.web.RequestHandler):
    pass


class GreetingHandler(AppBaseHandler):
    def get(self):
        name = self.get_argument("name")
        # ruleid: fx-py-022-reflected-xss
        self.write("<p>" + name + "</p>")
