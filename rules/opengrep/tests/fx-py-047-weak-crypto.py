import os

from Crypto.Cipher import AES, DES
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def a(key, data):
    # ruleid: fx-py-047-weak-crypto
    return DES.new(key, DES.MODE_CBC).encrypt(data)


def b(key, data):
    # ruleid: fx-py-047-weak-crypto
    return AES.new(key, AES.MODE_ECB).encrypt(data)


def c(key):
    # ruleid: fx-py-047-weak-crypto
    return Cipher(algorithms.AES(key), modes.ECB())


def d(key):
    # ruleid: fx-py-047-weak-crypto
    return AES.new(key, AES.MODE_CBC, b"0000000000000000")


def ok_a(key):
    # ok: fx-py-047-weak-crypto
    return AES.new(key, AES.MODE_GCM, nonce=os.urandom(12))


def ok_b(key):
    # ok: fx-py-047-weak-crypto
    return Cipher(algorithms.AES(key), modes.GCM(os.urandom(12)))
