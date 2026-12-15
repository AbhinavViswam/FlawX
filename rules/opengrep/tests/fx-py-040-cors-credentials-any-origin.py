from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from flask import Flask
from flask_cors import CORS

app = Flask(__name__)
api = FastAPI()

# ruleid: fx-py-040-cors-credentials-any-origin
CORS(app, supports_credentials=True)

# ruleid: fx-py-040-cors-credentials-any-origin
api.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True, allow_methods=["*"])

# ok: fx-py-040-cors-credentials-any-origin
CORS(app, origins=["https://app.example.com"], supports_credentials=True)

# ok: fx-py-040-cors-credentials-any-origin
api.add_middleware(CORSMiddleware, allow_origins=["https://app.example.com"], allow_credentials=True)

CORS_ALLOW_CREDENTIALS = True
# ruleid: fx-py-040-cors-credentials-any-origin
CORS_ALLOW_ALL_ORIGINS = True


# --- aiohttp and Tornado (FX-110) ---
import aiohttp_cors
import tornado.web


def setup_cors(app):
    # ruleid: fx-py-040-cors-credentials-any-origin
    aiohttp_cors.setup(app, defaults={"*": aiohttp_cors.ResourceOptions(allow_credentials=True, expose_headers="*")})
    # ok: fx-py-040-cors-credentials-any-origin
    aiohttp_cors.setup(app, defaults={"https://app.example.com": aiohttp_cors.ResourceOptions(allow_credentials=True)})


class CorsHandler(tornado.web.RequestHandler):
    def set_default_headers(self):
        # ruleid: fx-py-040-cors-credentials-any-origin
        self.set_header("Access-Control-Allow-Origin", self.request.headers.get("Origin", ""))
        self.set_header("Access-Control-Allow-Credentials", "true")


class PublicCorsHandler(tornado.web.RequestHandler):
    def set_default_headers(self):
        # ok: fx-py-040-cors-credentials-any-origin
        self.set_header("Access-Control-Allow-Origin", self.request.headers.get("Origin", ""))
