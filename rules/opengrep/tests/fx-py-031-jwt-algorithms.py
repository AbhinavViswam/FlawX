from jose import jwt


def a(token, key):
    # ruleid: fx-py-031-jwt-algorithms
    return jwt.decode(token, key)


def b(token, key):
    # ruleid: fx-py-031-jwt-algorithms
    return jwt.decode(token, key, algorithms=["HS256", "none"])


def ok_a(token, key):
    # ok: fx-py-031-jwt-algorithms
    return jwt.decode(token, key, algorithms=["HS256"])
