import json
import pickle

import yaml


def a(blob):
    # ruleid: fx-py-008-unsafe-deserialization
    return pickle.loads(blob)


def b(text):
    # ruleid: fx-py-008-unsafe-deserialization
    return yaml.load(text)


def c(text):
    # ruleid: fx-py-008-unsafe-deserialization
    return yaml.load(text, Loader=yaml.Loader)


def d(text):
    # ruleid: fx-py-008-unsafe-deserialization
    return yaml.unsafe_load(text)


def ok_a(text):
    # ok: fx-py-008-unsafe-deserialization
    return yaml.safe_load(text)


def ok_b(text):
    # ok: fx-py-008-unsafe-deserialization
    return yaml.load(text, Loader=yaml.SafeLoader)


def ok_c(text):
    # ok: fx-py-008-unsafe-deserialization
    return json.loads(text)
