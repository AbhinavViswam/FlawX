"""Old report helpers, kept around "just in case" (not imported by app.py). DELIBERATELY VULNERABLE.

Needs packages the demo doesn't install (jinja2 comes with Flask; pycryptodome does not), so it is
only here to be scanned.
"""

import xml.sax
from xml.sax.handler import feature_external_ges

import jinja2
import requests
from Crypto.Cipher import DES

PRICE_FEED_URL = "https://prices.example.com/feed.xml"

env = jinja2.Environment(loader=jinja2.FileSystemLoader("templates"))


def fetch_price_feed():
    return requests.get(PRICE_FEED_URL, timeout=10, verify=False).content


def xml_parser(handler):
    parser = xml.sax.make_parser()
    parser.setFeature(feature_external_ges, True)
    parser.setContentHandler(handler)
    return parser


def encrypt_report(key, data):
    return DES.new(key, DES.MODE_CBC).encrypt(data)
