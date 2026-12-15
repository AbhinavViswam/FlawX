from django.utils.html import format_html
from django.utils.safestring import mark_safe
from markupsafe import Markup


def a(comment):
    # ruleid: fx-py-021-mark-safe
    return mark_safe(f"<p>{comment}</p>")


def b(bio):
    # ruleid: fx-py-021-mark-safe
    return Markup(bio)


def ok_a(comment):
    # ok: fx-py-021-mark-safe
    return format_html("<p>{}</p>", comment)


def ok_b(name):
    # ok: fx-py-021-mark-safe
    return Markup("<b>{}</b>").format(name)


def ok_c():
    # ok: fx-py-021-mark-safe
    return mark_safe("<br>")
