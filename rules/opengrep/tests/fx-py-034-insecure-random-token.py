import random
import secrets
import string


def a():
    # ruleid: fx-py-034-insecure-random-token
    otp = random.randint(100000, 999999)
    return otp


def b():
    # ruleid: fx-py-034-insecure-random-token
    reset_token = "".join(random.choice(string.ascii_letters) for _ in range(32))
    return reset_token


def make_api_key():
    # ruleid: fx-py-034-insecure-random-token
    return "%032x" % random.getrandbits(128)


def ok_a():
    # ok: fx-py-034-insecure-random-token
    token = secrets.token_urlsafe(32)
    return token


def ok_b(items):
    # ok: fx-py-034-insecure-random-token
    sample = random.choice(items)
    return sample
