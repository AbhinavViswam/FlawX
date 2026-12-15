import ast


def a(expr):
    # ruleid: fx-py-003-code-injection
    return eval(expr)


def b(code, env):
    # ruleid: fx-py-003-code-injection
    exec(code, env)


def c(src):
    # ruleid: fx-py-003-code-injection
    return compile(src, "<string>", "exec")


def ok_a(text):
    # ok: fx-py-003-code-injection
    return ast.literal_eval(text)


def ok_b():
    # ok: fx-py-003-code-injection
    return eval("1 + 1")


def ok_c(df):
    # ok: fx-py-003-code-injection
    return df.eval("a + b")


# --- aiohttp and Tornado handlers (FX-111) ---
import tornado.web


async def aio_calc(request):
    data = await request.json()
    # ruleid: fx-py-003-code-injection
    return eval(data["expr"])


class TornadoCalc(tornado.web.RequestHandler):
    def get(self):
        # ruleid: fx-py-003-code-injection
        self.write(str(eval(self.get_argument("expr"))))

    def post(self):
        # ok: fx-py-003-code-injection
        self.write(str(ast.literal_eval(self.get_argument("expr"))))
