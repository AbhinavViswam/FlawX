from django.http import HttpResponseRedirect
from fastapi import FastAPI
from fastapi.responses import RedirectResponse
from flask import Flask, redirect, request, url_for

app = Flask(__name__)
api = FastAPI()


@app.route("/login")
def login():
    # ruleid: fx-py-006-open-redirect
    return redirect(request.args.get("next"))


def django_view(request):
    # ruleid: fx-py-006-open-redirect
    return HttpResponseRedirect(request.GET.get("next", "/"))


@api.get("/go")
async def go(to: str):
    # ruleid: fx-py-006-open-redirect
    return RedirectResponse(to)


@app.route("/ok")
def ok():
    # ok: fx-py-006-open-redirect
    return redirect(url_for("index"))


@api.get("/jobs/start")
async def start(path: str):
    job = start_job(path)
    # ok: fx-py-006-open-redirect
    return RedirectResponse(f"/jobs/{job.id}", status_code=303)


@api.get("/items/open")
async def open_item(item_id: str):
    # ok: fx-py-006-open-redirect
    return RedirectResponse(f"/items/{item_id}")


def start_job(path):
    return path


# --- aiohttp and Tornado input styles (FX-111) ---
import tornado.web
from aiohttp import web


async def aio_login(request):
    # ruleid: fx-py-006-open-redirect
    raise web.HTTPFound(request.query.get("next", "/"))


async def aio_logout(request):
    form = await request.post()
    # ruleid: fx-py-006-open-redirect
    raise web.HTTPSeeOther(location=form["next"])


class TornadoLogin(tornado.web.RequestHandler):
    def get(self):
        # ruleid: fx-py-006-open-redirect
        self.redirect(self.get_argument("next"))


class TornadoHome(tornado.web.RequestHandler):
    def get(self):
        # ok: fx-py-006-open-redirect
        self.redirect("/home")
