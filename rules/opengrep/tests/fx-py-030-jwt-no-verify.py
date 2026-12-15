import jwt
from jose import jwt as jose_jwt


def a(token):
    # ruleid: fx-py-030-jwt-no-verify
    return jwt.decode(token, options={"verify_signature": False})


def b(token, key):
    # ruleid: fx-py-030-jwt-no-verify
    return jwt.decode(token, key, verify=False)


def c(token):
    # ruleid: fx-py-030-jwt-no-verify
    return jose_jwt.get_unverified_claims(token)


def ok_a(token, key):
    # ok: fx-py-030-jwt-no-verify
    return jwt.decode(token, key, algorithms=["HS256"])
