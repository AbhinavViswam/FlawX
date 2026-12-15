import jinja2
from flask import Flask, render_template, render_template_string, request

app = Flask(__name__)
PAGE = "<h1>Hello {{ name }}</h1>"


@app.route("/hello")
def hello():
    name = request.args.get("name", "")
    # ruleid: fx-py-007-template-injection
    return render_template_string(f"<h1>Hello {name}</h1>")


def b(body):
    # ruleid: fx-py-007-template-injection
    return jinja2.Template(body).render()


def c(env: jinja2.Environment, text):
    # ruleid: fx-py-007-template-injection
    return env.from_string("Dear " + text).render()


def ok_a(name):
    # ok: fx-py-007-template-injection
    return render_template_string("<h1>Hello {{ name }}</h1>", name=name)


def ok_b(name):
    # ok: fx-py-007-template-injection
    return render_template_string(PAGE, name=name)


def ok_c(name):
    # ok: fx-py-007-template-injection
    return render_template("hello.html", name=name)
