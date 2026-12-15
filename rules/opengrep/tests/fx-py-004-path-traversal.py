import os
from pathlib import Path

from fastapi import FastAPI
from flask import Flask, request, send_file, send_from_directory
from werkzeug.utils import secure_filename

app = Flask(__name__)
api = FastAPI()


@app.route("/download")
def download():
    name = request.args.get("file")
    # ruleid: fx-py-004-path-traversal
    return send_file(os.path.join("/srv/files", name))


@app.route("/read/<path:name>")
def read(name):
    # ruleid: fx-py-004-path-traversal
    with open("uploads/" + name) as fh:
        return fh.read()


@api.get("/logs")
async def logs(file: str):
    # ruleid: fx-py-004-path-traversal
    return Path("/var/log/app", file).read_text()


def django_view(request):
    # ruleid: fx-py-004-path-traversal
    os.remove(request.GET["path"])


@app.route("/avatar")
def avatar():
    target = Path("/srv/avatars") / request.args["name"]
    # ruleid: fx-py-004-path-traversal
    return target.read_bytes()


@api.get("/report/{fmt}")
def report(fmt: str):
    written = write_reports(fmt)
    path = written.get(fmt)
    # ok: fx-py-004-path-traversal
    return path.read_bytes()


def write_reports(fmt):
    return {fmt: Path("/tmp/report." + fmt)}


@app.route("/ok1")
def ok1():
    name = secure_filename(request.args.get("file", ""))
    # ok: fx-py-004-path-traversal
    return send_file(os.path.join("/srv/files", name))


@app.route("/ok2")
def ok2():
    # ok: fx-py-004-path-traversal
    return send_from_directory("/srv/files", request.args["file"])


def ok3():
    # ok: fx-py-004-path-traversal
    return open("config.ini").read()


@api.get("/scan")
async def scan(folder: str):
    # ok: fx-py-004-path-traversal
    target = Path(folder)
    return {"name": target.name}


# --- aiohttp and Tornado input styles (FX-111) ---
import tornado.web
from aiohttp import web


async def aio_download(request):
    name = request.match_info["name"]
    # ruleid: fx-py-004-path-traversal
    return web.FileResponse(os.path.join("uploads", name))


async def aio_read(request):
    # ruleid: fx-py-004-path-traversal
    with open("uploads/" + request.query["file"]) as fh:
        return web.Response(text=fh.read())


class TornadoDownload(tornado.web.RequestHandler):
    def get(self):
        # ruleid: fx-py-004-path-traversal
        with open("uploads/" + self.get_argument("file")) as fh:
            self.write(fh.read())


class TornadoPathArg(tornado.web.RequestHandler):
    def get(self, name):
        # ruleid: fx-py-004-path-traversal
        with open(os.path.join("uploads", name)) as fh:
            self.write(fh.read())

    def helper(self, name):
        # ok: fx-py-004-path-traversal
        return open(os.path.join("uploads", name))


async def aio_safe(request):
    # ok: fx-py-004-path-traversal
    return web.FileResponse(os.path.join("uploads", secure_filename(request.query["file"])))


class AppBaseHandler(tornado.web.RequestHandler):
    pass


class SubclassFileHandler(AppBaseHandler):
    def get(self, name):
        # ruleid: fx-py-004-path-traversal
        with open("uploads/" + name) as fh:
            self.write(fh.read())
