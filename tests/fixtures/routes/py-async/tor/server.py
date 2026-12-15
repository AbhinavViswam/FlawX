import tornado.web


class BaseHandler(tornado.web.RequestHandler):
    def get_current_user(self):
        return self.get_secure_cookie("user")


class AuthedBase(BaseHandler):
    def prepare(self):
        if not self.current_user:
            raise tornado.web.HTTPError(401)


class MainHandler(BaseHandler):
    def get(self):
        self.write("hi " + self.get_argument("name", ""))


class ProfileHandler(BaseHandler):
    @tornado.web.authenticated
    def get(self):
        self.write("me")

    def post(self):
        self.write(self.get_body_argument("bio"))


class AdminHandler(AuthedBase):
    def get(self, user_id):
        self.write(user_id)


def make_app():
    return tornado.web.Application(
        [
            (r"/", MainHandler),
            (r"/profile/?", ProfileHandler),
            tornado.web.url(r"/admin/users/(\d+)$", AdminHandler, name="admin_user"),
            (r"/files/(?P<path>.*)", tornado.web.StaticFileHandler, {"path": "static"}),
        ]
    )
