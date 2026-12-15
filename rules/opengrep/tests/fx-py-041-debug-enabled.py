import os

from fastapi import FastAPI
from flask import Flask

app = Flask(__name__)

# ruleid: fx-py-041-debug-enabled
DEBUG = True

# ruleid: fx-py-041-debug-enabled
api = FastAPI(debug=True)

# ok: fx-py-041-debug-enabled
api2 = FastAPI(title="shop")

# ok: fx-py-041-debug-enabled
DEBUG_FROM_ENV = os.environ.get("DJANGO_DEBUG") == "1"

if __name__ == "__main__":
    # ruleid: fx-py-041-debug-enabled
    app.run(host="0.0.0.0", debug=True)
    # ok: fx-py-041-debug-enabled
    app.run(debug=False)


# --- Tornado (FX-110) ---
import os

import tornado.web

# ruleid: fx-py-041-debug-enabled
tornado_app = tornado.web.Application([], debug=True)

# ok: fx-py-041-debug-enabled
tornado_prod = tornado.web.Application([], debug=os.environ.get("TORNADO_DEBUG") == "1")
