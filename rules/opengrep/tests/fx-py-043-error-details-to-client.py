import logging
import traceback

from fastapi import FastAPI, HTTPException
from flask import Flask, jsonify

app = Flask(__name__)
api = FastAPI()
log = logging.getLogger(__name__)


@app.route("/a")
def a():
    try:
        return do_work()
    except Exception as exc:
        # ruleid: fx-py-043-error-details-to-client
        return jsonify(error=str(exc)), 500


@api.get("/b")
def b():
    try:
        return do_work()
    except Exception as err:
        # ruleid: fx-py-043-error-details-to-client
        raise HTTPException(status_code=500, detail=str(err)) from err


@app.route("/d")
def d():
    try:
        return do_work()
    except Exception as exc:
        # ruleid: fx-py-043-error-details-to-client
        return str(exc), 500


@api.get("/ok-validation")
def ok_validation(value: str):
    try:
        return parse(value)
    except ValueError as err:
        # ok: fx-py-043-error-details-to-client
        raise HTTPException(status_code=400, detail=str(err)) from err


def helper():
    try:
        return do_work()
    except Exception as exc:
        # ok: fx-py-043-error-details-to-client
        return str(exc)


@app.route("/c")
def c():
    try:
        return do_work()
    except Exception:
        # ruleid: fx-py-043-error-details-to-client
        return traceback.format_exc(), 500


@app.route("/ok")
def ok():
    try:
        return do_work()
    except Exception:
        log.exception("work failed")
        # ok: fx-py-043-error-details-to-client
        return jsonify(error="internal error"), 500


def do_work():
    return "done"


def parse(value):
    return int(value)


# --- aiohttp and Tornado (FX-110) ---
import tornado.web
from aiohttp import web


async def aio_items(request):
    try:
        return web.json_response(await load_items())
    except Exception as exc:
        # ruleid: fx-py-043-error-details-to-client
        return web.json_response({"error": str(exc)}, status=500)


async def aio_items_safe(request):
    try:
        return web.json_response(await load_items())
    except Exception:
        # ok: fx-py-043-error-details-to-client
        return web.json_response({"error": "internal error"}, status=500)


class TornadoItems(tornado.web.RequestHandler):
    def get(self):
        try:
            self.write(load_items_sync())
        except Exception as exc:
            self.set_status(500)
            # ruleid: fx-py-043-error-details-to-client
            self.finish({"error": str(exc)})


# ruleid: fx-py-043-error-details-to-client
tornado_app = tornado.web.Application([], serve_traceback=True)
