import hashlib

from werkzeug.security import generate_password_hash


def a(password):
    # ruleid: fx-py-033-weak-password-hashing
    return hashlib.md5(password.encode()).hexdigest()


def b(user):
    # ruleid: fx-py-033-weak-password-hashing
    return hashlib.sha256(user.password.encode("utf-8")).hexdigest()


# ruleid: fx-py-033-weak-password-hashing
PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.UnsaltedMD5PasswordHasher",
]


def ok_a(password):
    # ok: fx-py-033-weak-password-hashing
    return generate_password_hash(password)


def ok_b(data):
    # ok: fx-py-033-weak-password-hashing
    return hashlib.sha256(data).hexdigest()
