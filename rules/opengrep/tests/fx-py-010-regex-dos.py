import re

from flask import Flask, request

app = Flask(__name__)


@app.route("/search")
def search():
    pattern = request.args.get("q", "")
    # ruleid: fx-py-010-regex-dos
    rx = re.compile(pattern)
    return str(bool(rx.search("text")))


def django_view(request):
    # ruleid: fx-py-010-regex-dos
    return re.findall(request.GET["re"], "haystack")


@app.route("/ok")
def ok():
    # ok: fx-py-010-regex-dos
    return str(re.search(re.escape(request.args["q"]), "text"))


# --- aiohttp and Tornado input styles (FX-111) ---
import tornado.web


async def aio_search(request):
    # ruleid: fx-py-010-regex-dos
    return re.search(request.query["q"], "text")


class TornadoSearch(tornado.web.RequestHandler):
    def get(self):
        # ruleid: fx-py-010-regex-dos
        self.write(str(re.match(self.get_argument("q"), "text")))

    def post(self):
        # ok: fx-py-010-regex-dos
        self.write(str(re.match(re.escape(self.get_argument("q")), "text")))
