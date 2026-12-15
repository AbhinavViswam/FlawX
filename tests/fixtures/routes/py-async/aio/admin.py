from aiohttp import web


@web.middleware
async def auth_middleware(request, handler):
    return await handler(request)


async def stats(request):
    return web.json_response({})


def make_admin():
    admin_app = web.Application(middlewares=[auth_middleware])
    admin_app.router.add_get("/stats", stats)
    return admin_app
