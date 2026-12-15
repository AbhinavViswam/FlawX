import ssl

import httpx
import requests


def a(url):
    # ruleid: fx-py-046-tls-verification-disabled
    return requests.get(url, verify=False)


def b():
    # ruleid: fx-py-046-tls-verification-disabled
    return httpx.Client(verify=False)


def c():
    # ruleid: fx-py-046-tls-verification-disabled
    return ssl._create_unverified_context()


def d():
    ctx = ssl.create_default_context()
    # ruleid: fx-py-046-tls-verification-disabled
    ctx.check_hostname = False
    # ruleid: fx-py-046-tls-verification-disabled
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def ok_a(url):
    # ok: fx-py-046-tls-verification-disabled
    return requests.get(url, verify="/etc/ssl/internal-ca.pem")


def ok_b(url):
    # ok: fx-py-046-tls-verification-disabled
    return requests.get(url, timeout=5)
