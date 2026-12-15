import os

import jwt
from flask import Flask

app = Flask(__name__)

# ruleid: fx-py-032-hardcoded-secret
SECRET_KEY = "django-insecure-flawxdemo0000000000000000000000"

# ruleid: fx-py-032-hardcoded-secret
app.secret_key = "flawx-demo-not-a-real-key"

# ruleid: fx-py-032-hardcoded-secret
app.config["SECRET_KEY"] = "flawx-demo-not-a-real-key"

# ruleid: fx-py-032-hardcoded-secret
JWT_SECRET = os.environ.get("JWT_SECRET", "flawx-demo-fallback")


def issue(user_id):
    # ruleid: fx-py-032-hardcoded-secret
    return jwt.encode({"sub": user_id}, "flawx-demo-jwt-secret", algorithm="HS256")


# ruleid: fx-py-032-hardcoded-secret
JWT_SECRET_KEY = "flawx-demo-jwt-secret-key"


def issue_with_constant(user_id):
    # ok: fx-py-032-hardcoded-secret
    return jwt.encode({"sub": user_id}, JWT_SECRET_KEY, algorithm="HS256")


# ok: fx-py-032-hardcoded-secret
SECRET_KEY_ENV = os.environ["SECRET_KEY"]

# ok: fx-py-032-hardcoded-secret
app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]

# ok: fx-py-032-hardcoded-secret
APP_NAME = "my-flawx-demo-application"

# ok: fx-py-032-hardcoded-secret
SECRET = ""
