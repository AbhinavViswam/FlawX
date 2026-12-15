import hashlib
import hmac


def a(body, key, signature):
    expected = hmac.new(key, body, hashlib.sha256).hexdigest()
    # ruleid: fx-py-035-non-constant-time-compare
    return expected == signature


def b(request, settings):
    # ruleid: fx-py-035-non-constant-time-compare
    if request.headers.get("X-Api-Key") != settings.api_key:
        raise PermissionError


def ok_a(body, key, signature):
    expected = hmac.new(key, body, hashlib.sha256).hexdigest()
    # ok: fx-py-035-non-constant-time-compare
    return hmac.compare_digest(expected, signature)


def ok_b(signature):
    # ok: fx-py-035-non-constant-time-compare
    return signature == None


def ok_checksum(path, expected):
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    # ok: fx-py-035-non-constant-time-compare
    return digest != expected


def ok_c(count, total):
    # ok: fx-py-035-non-constant-time-compare
    return count == total
