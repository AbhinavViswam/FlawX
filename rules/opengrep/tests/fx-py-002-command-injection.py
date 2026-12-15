import asyncio
import os
import subprocess


def a(host):
    # ruleid: fx-py-002-command-injection
    os.system("ping -c 1 " + host)


def b(path):
    # ruleid: fx-py-002-command-injection
    return os.popen(f"ls {path}").read()


def c(name):
    # ruleid: fx-py-002-command-injection
    subprocess.run(f"convert {name} out.png", shell=True)


def d(cmd):
    # ruleid: fx-py-002-command-injection
    return subprocess.check_output(cmd, shell=True)


def e(arg):
    # ruleid: fx-py-002-command-injection
    return subprocess.getoutput("whois " + arg)


async def f(cmd):
    # ruleid: fx-py-002-command-injection
    await asyncio.create_subprocess_shell(cmd)


def ok_a(host):
    # ok: fx-py-002-command-injection
    subprocess.run(["ping", "-c", "1", host])


def ok_b():
    # ok: fx-py-002-command-injection
    os.system("clear")


def ok_c():
    # ok: fx-py-002-command-injection
    subprocess.run("git status", shell=True)


# --- aiohttp and Tornado handlers (FX-111) ---
import tornado.web


async def aio_ping(request):
    # ruleid: fx-py-002-command-injection
    await asyncio.create_subprocess_shell("ping -c 1 " + request.query["host"])


class TornadoPing(tornado.web.RequestHandler):
    def get(self):
        # ruleid: fx-py-002-command-injection
        subprocess.run("ping -c 1 " + self.get_argument("host"), shell=True)

    def post(self):
        # ok: fx-py-002-command-injection
        subprocess.run(["ping", "-c", "1", self.get_argument("host")])
