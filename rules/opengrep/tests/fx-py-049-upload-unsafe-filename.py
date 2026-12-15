import os

from flask import Flask, request
from werkzeug.utils import secure_filename

app = Flask(__name__)


@app.route("/upload", methods=["POST"])
def upload():
    f = request.files["file"]
    # ruleid: fx-py-049-upload-unsafe-filename
    f.save(os.path.join("uploads", f.filename))
    return "ok"


@app.route("/upload2", methods=["POST"])
def upload2():
    f = request.files["file"]
    # ok: fx-py-049-upload-unsafe-filename
    f.save(os.path.join("uploads", secure_filename(f.filename)))
    return "ok"
