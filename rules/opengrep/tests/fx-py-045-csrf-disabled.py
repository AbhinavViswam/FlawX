from django.http import HttpResponse
from django.views.decorators.csrf import csrf_exempt, csrf_protect


# ruleid: fx-py-045-csrf-disabled
@csrf_exempt
def transfer(request):
    return HttpResponse("ok")


# ok: fx-py-045-csrf-disabled
@csrf_protect
def profile(request):
    return HttpResponse("ok")


# ruleid: fx-py-045-csrf-disabled
WTF_CSRF_ENABLED = False


# --- Tornado (FX-110) ---
import tornado.web

# ruleid: fx-py-045-csrf-disabled
tornado_app = tornado.web.Application([], cookie_secret="x", xsrf_cookies=False)

# ok: fx-py-045-csrf-disabled
tornado_safe = tornado.web.Application([], cookie_secret="x", xsrf_cookies=True)


class NoXsrfHandler(tornado.web.RequestHandler):
    # ruleid: fx-py-045-csrf-disabled
    def check_xsrf_cookie(self):
        pass


class StrictXsrfHandler(tornado.web.RequestHandler):
    # ok: fx-py-045-csrf-disabled
    def check_xsrf_cookie(self):
        super().check_xsrf_cookie()
