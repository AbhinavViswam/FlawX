from aio import admin
from aiohttp import web
from aiohttp_security import check_authorized

routes = web.RouteTableDef()


@routes.get("/")
async def index(request):
    return web.Response(text="hi")


@routes.post("/orders/{id:\\d+}")
async def update_order(request):
    await check_authorized(request)
    data = await request.post()
    return web.json_response({"id": request.match_info["id"], "item": data["item"]})


@routes.view("/items")
class ItemsView(web.View):
    async def get(self):
        return web.json_response([])

    async def post(self):
        return web.json_response({})


async def search(request):
    return web.json_response({"q": request.query.get("q")})


def make_app():
    app = web.Application()
    app.add_routes(routes)
    app.add_routes([web.get("/search", search)])
    app.router.add_get("/health", search)
    app.add_subapp("/admin/", admin.make_admin())
    return app
