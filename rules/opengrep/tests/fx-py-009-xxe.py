import xml.sax
from xml.sax.handler import feature_external_ges

from lxml import etree


def a(data):
    # ruleid: fx-py-009-xxe
    parser = etree.XMLParser(resolve_entities=True)
    return etree.fromstring(data, parser)


def b():
    parser = xml.sax.make_parser()
    # ruleid: fx-py-009-xxe
    parser.setFeature(feature_external_ges, True)
    return parser


def ok_a(data):
    # ok: fx-py-009-xxe
    parser = etree.XMLParser(resolve_entities=False, no_network=True)
    return etree.fromstring(data, parser)
