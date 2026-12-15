"""Fastify, Koa and NestJS route map + ZAP seeds (FX-108). Fixture projects; no tools/network."""

from __future__ import annotations

from pathlib import Path

from flawx.checks.code.routes import Route, express_routes, route_map
from flawx.checks.code.routes_nest import nest_routes
from flawx.runners.zap_seed import route_seeds

REPO = Path(__file__).resolve().parents[2]
FIXTURES = REPO / "tests" / "fixtures" / "routes" / "js-frameworks"


def by_key(routes: list[Route]) -> dict[str, Route]:
    return {f"{r.method} {r.path}": r for r in routes}


def write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_routes_fastify_options_route_object_hooks_and_register_prefix() -> None:
    routes = by_key(r for r in route_map(FIXTURES / "fastify"))
    assert set(routes) == {
        "GET /health",
        "GET /me",
        "GET /items",
        "POST /items",
        "DELETE /items/:id",
        "GET /admin/users",
        "POST /admin/users/:id/ban",
    }
    assert {r.framework for r in routes.values()} == {"fastify"}
    assert routes["GET /health"].auth is False
    assert routes["GET /me"].auth is True  # { preHandler: [fastify.authenticate] }
    assert routes["GET /me"].middleware == ("fastify.authenticate",)
    assert routes["GET /items"].auth is False  # schema `url:` keys are not the route URL
    assert routes["DELETE /items/:id"].auth is True  # inline onRequest calling jwtVerify()
    # register(require("./routes/admin"), { prefix }) + addHook("onRequest", authenticate)
    assert routes["GET /admin/users"].auth is True
    assert routes["GET /admin/users"].file == "routes/admin.js"
    assert routes["GET /admin/users"].middleware == ("onRequest:fastify.authenticate",)


def test_routes_koa_router_prefixes_named_routes_and_global_auth() -> None:
    routes = by_key(route_map(FIXTURES / "koa"))
    assert set(routes) == {
        "GET /public/ping",
        "GET /public/login",  # router.get("login-page", "/login", ...)
        "GET /api/orders/:id",
        "POST /api/orders",
    }
    assert {r.framework for r in routes.values()} == {"koa"}
    assert routes["GET /public/ping"].auth is False  # mounted before app.use(jwt(...))
    assert routes["GET /api/orders/:id"].auth is True  # mounted after app.use(jwt(...))
    assert routes["GET /api/orders/:id"].middleware == ("jwt",)


def test_routes_nest_controllers_guards_public_and_global_prefix() -> None:
    routes = by_key(nest_routes(FIXTURES / "nest"))
    assert set(routes) == {
        "GET /api/users",
        "GET /api/users/:id",
        "POST /api/users",
        "DELETE /api/users/:id",
        "GET /api/admin/stats",
        "GET /api/admin/status",
    }
    assert {r.framework for r in routes.values()} == {"nestjs"}
    assert routes["GET /api/users"].auth is False  # ThrottlerGuard is not auth
    assert routes["GET /api/users/:id"].auth is True
    assert routes["GET /api/users/:id"].middleware == ("AuthGuard('jwt')",)
    assert routes["POST /api/users"].middleware == ("JwtAuthGuard", "RolesGuard")
    assert routes["DELETE /api/users/:id"].auth is False
    assert routes["GET /api/admin/stats"].auth is True  # class-level @UseGuards
    assert routes["GET /api/admin/status"].auth is False  # @Public()
    assert routes["GET /api/admin/status"].middleware == ("@Public",)
    assert routes["GET /api/users/:id"].line == 13


def test_routes_nest_global_app_guard_protects_every_route(tmp_path: Path) -> None:
    write(
        tmp_path,
        "app.module.ts",
        'import { APP_GUARD } from "@nestjs/core";\n'
        "@Module({ providers: [{ provide: APP_GUARD, useClass: JwtAuthGuard }] })\n"
        "export class AppModule {}\n",
    )
    write(
        tmp_path,
        "cats.controller.ts",
        'import { Controller, Get } from "@nestjs/common";\n'
        '@Controller("cats")\n'
        "export class CatsController {\n"
        "  @Get()\n"
        "  list() { return []; }\n"
        "  @Public()\n"
        '  @Get("open")\n'
        "  open() { return []; }\n"
        "}\n",
    )
    routes = by_key(nest_routes(tmp_path))
    assert routes["GET /cats"].auth is True
    assert routes["GET /cats"].middleware == ("APP_GUARD:JwtAuthGuard",)
    assert routes["GET /cats/open"].auth is False


def test_routes_express_global_auth_before_mount_covers_mounted_router(tmp_path: Path) -> None:
    write(
        tmp_path,
        "app.js",
        'const api = require("./api");\n'
        "const app = express();\n"
        "app.use(requireAuth);\n"
        'app.use("/api", api);\n',
    )
    write(
        tmp_path, "api.js", 'const r = express.Router();\nr.get("/me", h);\nmodule.exports = r;\n'
    )
    routes = by_key(express_routes(tmp_path))
    assert routes["GET /api/me"].auth is True
    assert routes["GET /api/me"].middleware == ("requireAuth",)
    assert routes["GET /api/me"].framework == "express"


def test_routes_http_client_calls_are_not_routes(tmp_path: Path) -> None:
    write(
        tmp_path,
        "users.service.ts",
        "export class UsersService {\n"
        '  load() { return this.http.get("/users"); }\n'
        '  more() { return this.httpService.get("/more"); }\n'
        "}\n",
    )
    assert route_map(tmp_path) == []


def test_zap_seeds_koa_and_nest_params() -> None:
    seeds = {(s.method, s.path): s for s in route_seeds([FIXTURES], include_unsafe=True)}
    assert ("GET", "/api/orders/1?expand=1") in seeds  # Koa ctx.query.expand
    assert seeds[("POST", "/api/orders")].body == '{"item": "1"}'  # ctx.request.body.item
    assert ("GET", "/api/users?page=1&term=1") in seeds  # @Query("page") + q.term
    assert seeds[("POST", "/api/users")].body == '{"email": "1", "role": "1"}'  # dto fields


# --- FX-112: inline Fastify plugins, NestJS RouterModule / versioning / custom decorators -------

NEST_ADVANCED = REPO / "tests" / "fixtures" / "routes" / "nest-advanced"
FASTIFY_INLINE = REPO / "tests" / "fixtures" / "routes" / "fastify-inline"


def test_routes_fastify_inline_plugins_scope_prefix_and_hooks() -> None:
    routes = by_key(route_map(FASTIFY_INLINE))
    assert set(routes) == {
        "GET /",
        "GET /public/status",
        "GET /v1/me",
        "DELETE /v1/admin/users/:id",
        "GET /after",
    }
    # The onRequest hook only protects the plugin it was added in (and its children).
    assert routes["GET /"].auth is False
    assert routes["GET /after"].auth is False
    assert routes["GET /public/status"].auth is False
    assert routes["GET /v1/me"].auth is True
    assert routes["DELETE /v1/admin/users/:id"].auth is True
    assert routes["DELETE /v1/admin/users/:id"].middleware == ("onRequest:api.authenticate",)


def test_routes_nest_router_module_versioning_and_custom_decorators() -> None:
    routes = by_key(nest_routes(NEST_ADVANCED))
    assert set(routes) == {
        "GET /api/v1/admin/users",  # RouterModule path + defaultVersion
        "POST /api/v2/admin/users",  # @Version("2")
        "GET /api/v1/admin/reports/daily",  # RouterModule children
        "GET /api/v3/cats/:id",  # @Controller({ version: "3" }), multi-line decorators
        "GET /api/v3/cats/open",
    }
    assert routes["GET /api/v1/admin/users"].auth is True  # @Auth() → applyDecorators(UseGuards)
    assert routes["GET /api/v1/admin/users"].middleware == ("JwtAuthGuard", "RolesGuard")
    assert routes["POST /api/v2/admin/users"].auth is False
    assert routes["GET /api/v3/cats/:id"].auth is True  # multi-line @UseGuards(...)
    assert routes["GET /api/v3/cats/:id"].line == 5
    assert routes["GET /api/v3/cats/open"].auth is False  # @Anyone() = SetMetadata(PUBLIC, true)


def test_zap_seeds_nest_multiline_decorators() -> None:
    seeds = {(s.method, s.path): s for s in route_seeds([NEST_ADVANCED], include_unsafe=True)}
    assert ("GET", "/api/v3/cats/1?fields=1") in seeds
    assert ("GET", "/api/v1/admin/users?page=1") in seeds
    assert seeds[("POST", "/api/v2/admin/users")].body == '{"name": "1"}'


def test_routes_same_file_router_mounts_prefix_and_unless(tmp_path: Path) -> None:
    write(
        tmp_path,
        "koa.js",
        'const Router = require("@koa/router");\n'
        'const router = new Router({ prefix: "/api" });\n'
        'router.get("/ping", async (ctx) => {});\n'
        'router.get("/orders", async (ctx) => {});\n'
        "app.use(jwt({ secret }).unless({ path: [/^\\/api\\/ping/, '/api/health'] }));\n"
        "app.use(router.routes());\n",
    )
    write(
        tmp_path,
        "express.js",
        "const app = express();\n"
        "const admin = express.Router();\n"
        'admin.get("/stats", (req, res) => {});\n'
        'app.use("/admin", requireAdmin, admin);\n',
    )
    routes = by_key(express_routes(tmp_path))
    assert routes["GET /api/ping"].auth is False  # excluded by .unless(/^\/api\/ping/)
    assert routes["GET /api/orders"].auth is True
    assert routes["GET /api/orders"].middleware == ("jwt",)
    assert routes["GET /admin/stats"].auth is True  # same-file router gets prefix + middleware
    assert routes["GET /admin/stats"].middleware == ("requireAdmin",)
