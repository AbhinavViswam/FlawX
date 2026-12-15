import sqlite3

import pandas
from django.db.models.expressions import RawSQL
from sqlalchemy import text


def a(conn: sqlite3.Connection, user_id: str) -> None:
    cur = conn.cursor()
    # ruleid: fx-py-001-sql-injection
    cur.execute(f"SELECT * FROM users WHERE id = {user_id}")


def b(cur, name):
    query = "SELECT * FROM users WHERE name = '%s'" % name
    # ruleid: fx-py-001-sql-injection
    cur.execute(query)


def c(cur, name):
    # ruleid: fx-py-001-sql-injection
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")


def d(User, name):
    # ruleid: fx-py-001-sql-injection
    return User.objects.raw("SELECT * FROM auth_user WHERE username = '{}'".format(name))


def e(session, order):
    # ruleid: fx-py-001-sql-injection
    return session.execute(text(f"SELECT * FROM items ORDER BY {order}"))


def f(conn, table):
    # ruleid: fx-py-001-sql-injection
    return pandas.read_sql(f"SELECT * FROM {table}", conn)


def g(qs, col):
    # ruleid: fx-py-001-sql-injection
    return qs.annotate(v=RawSQL("SELECT %s" % col, []))


def ok_a(cur, user_id):
    # ok: fx-py-001-sql-injection
    cur.execute("SELECT * FROM users WHERE id = %s", (user_id,))


def ok_b(User, name):
    # ok: fx-py-001-sql-injection
    return User.objects.raw("SELECT * FROM auth_user WHERE username = %s", [name])


def ok_migrate(conn, sql, version):
    # ok: fx-py-001-sql-injection
    conn.executescript(f"BEGIN;\n{sql}\nPRAGMA user_version = {version};\nCOMMIT;")


def ok_c(session, item_id):
    # ok: fx-py-001-sql-injection
    return session.execute(text("SELECT * FROM items WHERE id = :id"), {"id": item_id})


# --- aiohttp and Tornado handlers (FX-111) ---
import tornado.web


async def aio_user(request, cur):
    # ruleid: fx-py-001-sql-injection
    await cur.execute("SELECT * FROM users WHERE id = " + request.match_info["id"])


class TornadoUser(tornado.web.RequestHandler):
    def get(self):
        # ruleid: fx-py-001-sql-injection
        self.application.db.execute(f"SELECT * FROM users WHERE name = '{self.get_argument('name')}'")

    def post(self):
        # ok: fx-py-001-sql-injection
        self.application.db.execute("SELECT * FROM users WHERE name = %s", (self.get_argument("name"),))
