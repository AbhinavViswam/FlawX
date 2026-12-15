import urllib.request

import httpx
import requests
from fastapi import FastAPI
from flask import Flask, request

app = Flask(__name__)
api = FastAPI()


@app.route("/preview")
def preview():
    url = request.args.get("url")
    # ruleid: fx-py-005-ssrf
    return requests.get(url, timeout=5).text


@api.post("/hook")
async def hook(target: str):
    # ruleid: fx-py-005-ssrf
    return httpx.post(target, json={}).status_code


def django_view(request):
    # ruleid: fx-py-005-ssrf
    return urllib.request.urlopen(request.GET["u"]).read()


@app.route("/ok")
def ok():
    # ok: fx-py-005-ssrf
    return requests.get("https://api.example.com/status", timeout=5).text


def ok2(session):
    # ok: fx-py-005-ssrf
    return requests.get(session.config_url)


# --- aiohttp and Tornado input styles (FX-111) ---
import tornado.web
from aiohttp import web


async def aio_preview(request):
    data = await request.json()
    # ruleid: fx-py-005-ssrf
    return web.json_response(requests.get(data["url"]).json())


class TornadoPreview(tornado.web.RequestHandler):
    async def get(self):
        url = self.get_query_argument("url")
        async with httpx.AsyncClient() as client:
            # ruleid: fx-py-005-ssrf
            self.write((await client.get(url)).text)


async def aio_fixed(request):
    # ok: fx-py-005-ssrf
    return web.json_response(requests.get("https://api.example.com/status").json())


import aiohttp
from tornado.httpclient import AsyncHTTPClient


async def aio_fetch(request):
    async with aiohttp.ClientSession() as session:
        # ruleid: fx-py-005-ssrf
        async with session.get(request.query["url"]) as resp:
            return web.Response(text=await resp.text())


class TornadoFetch(tornado.web.RequestHandler):
    async def get(self):
        client = AsyncHTTPClient()
        # ruleid: fx-py-005-ssrf
        resp = await client.fetch(self.get_argument("url"))
        self.write(resp.body)

    async def post(self):
        async with aiohttp.ClientSession() as session:
            # ok: fx-py-005-ssrf
            async with session.get("https://api.example.com/status") as resp:
                self.write(await resp.text())
