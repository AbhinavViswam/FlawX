"""Flask / FastAPI / Django route map (FX-100). Small projects in tmp_path; no tools, no network."""

from __future__ import annotations

import textwrap
from pathlib import Path

from flawx.checks.code.routes import Route, route_map
from flawx.checks.code.routes_python import (
    HandlerParams,
    django_path,
    fastapi_path,
    flask_path,
    handler_params,
)
from flawx.runners.zap_seed import route_seeds

REPO = Path(__file__).resolve().parents[2]
FLASK_DEMO = REPO / "demo" / "vulnerable-flask"


def write(root: Path, files: dict[str, str]) -> Path:
    for name, body in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(body).lstrip(), encoding="utf-8")
    return root


def by_key(routes: list[Route]) -> dict[tuple[str, str], Route]:
    return {(r.method, r.path): r for r in routes}


# --- path conversion ---------------------------------------------------------------------------


def test_flask_path_converts_converters() -> None:
    assert flask_path("/users/<int:user_id>/files/<path:rest>") == "/users/:user_id/files/:rest*"
    assert flask_path("/u/<name>") == "/u/:name"


def test_fastapi_path_converts_params() -> None:
    assert fastapi_path("/items/{item_id}/{file_path:path}") == "/items/:item_id/:file_path*"


def test_django_path_converts_path_and_regex() -> None:
    assert django_path("articles/<int:year>/<slug:slug>/", regex=False) == ("articles/:year/:slug/")
    assert django_path(r"^users/(?P<pk>[0-9]+)/$", regex=True) == "users/:pk/"


# --- Flask -------------------------------------------------------------------------------------


def test_routes_flask_app_blueprints_and_auth(tmp_path: Path) -> None:
    write(
        tmp_path,
        {
            "app.py": """
                from flask import Flask
                from flask_login import login_required
                from views.admin import admin_bp
                from api import api_bp

                app = Flask(__name__)
                app.register_blueprint(admin_bp)
                app.register_blueprint(api_bp, url_prefix="/api/v2")

                @app.route("/")
                def index():
                    return "hi"

                @app.route("/account", methods=["GET", "POST"])
                @login_required
                def account():
                    return "me"

                @app.get("/items/<int:item_id>")
                def item(item_id):
                    return str(item_id)

                def legacy():
                    return "old"

                app.add_url_rule("/legacy", view_func=legacy, methods=["PUT"])
            """,
            "views/__init__.py": "",
            "views/admin.py": """
                from flask import Blueprint, session, abort

                admin_bp = Blueprint("admin", __name__, url_prefix="/admin")

                @admin_bp.before_request
                def require_admin():
                    if "user_id" not in session:
                        abort(401)

                @admin_bp.route("/users")
                def users():
                    return "all users"
            """,
            "api.py": """
                from flask import Blueprint, jsonify

                api_bp = Blueprint("api", __name__, url_prefix="/api/v1")

                @api_bp.route("/health")
                def health():
                    return jsonify(ok=True)

                @api_bp.post("/orders")
                def create_order():
                    if not current_user.is_authenticated:
                        return jsonify(error="login"), 401
                    return jsonify(ok=True)
            """,
        },
    )
    routes = by_key(route_map(tmp_path))
    assert set(routes) == {
        ("GET", "/"),
        ("GET", "/account"),
        ("POST", "/account"),
        ("GET", "/items/:item_id"),
        ("PUT", "/legacy"),
        ("GET", "/admin/users"),
        ("GET", "/api/v2/health"),  # register_blueprint's url_prefix wins
        ("POST", "/api/v2/orders"),
    }
    assert routes[("GET", "/")].auth is False
    assert routes[("GET", "/")].framework == "flask"
    assert routes[("GET", "/")].file == "app.py"
    assert routes[("POST", "/account")].auth is True
    assert routes[("POST", "/account")].middleware == ("login_required",)
    assert routes[("GET", "/items/:item_id")].auth is False
    assert routes[("GET", "/admin/users")].auth is True  # before_request hook
    assert routes[("GET", "/admin/users")].file == "views/admin.py"
    assert routes[("GET", "/api/v2/health")].auth is False
    assert routes[("POST", "/api/v2/orders")].auth is True  # in-handler check


def test_routes_flask_nested_blueprints(tmp_path: Path) -> None:
    write(
        tmp_path,
        {
            "app.py": """
                from flask import Flask, Blueprint

                app = Flask(__name__)
                parent = Blueprint("parent", __name__, url_prefix="/parent")
                child = Blueprint("child", __name__, url_prefix="/child")

                @child.route("/leaf")
                def leaf():
                    return "leaf"

                parent.register_blueprint(child)
                app.register_blueprint(parent)
            """,
        },
    )
    assert [(r.method, r.path) for r in route_map(tmp_path)] == [("GET", "/parent/child/leaf")]


def test_routes_flask_demo_app_is_mapped() -> None:
    routes = by_key(route_map(FLASK_DEMO))
    assert len(routes) == 19
    assert routes[("GET", "/users/:user_id")].file == "app.py"
    assert routes[("POST", "/login")].file == "auth.py"  # blueprint without a prefix
    assert routes[("POST", "/login")].auth is False
    assert routes[("POST", "/webhook")].auth is True  # signature check answers 401
    assert routes[("PATCH", "/profile")].auth is False
    assert all(r.framework == "flask" for r in routes.values())


# --- FastAPI -----------------------------------------------------------------------------------


def test_routes_fastapi_routers_prefixes_and_dependencies(tmp_path: Path) -> None:
    write(
        tmp_path,
        {
            "main.py": """
                from fastapi import Depends, FastAPI
                from app.deps import get_current_user, verify_admin
                from app.routers import items, users

                app = FastAPI()
                app.include_router(users.router, prefix="/v1")
                app.include_router(
                    items.router, prefix="/v1/items", dependencies=[Depends(verify_admin)]
                )

                @app.get("/")
                async def root():
                    return {"ok": True}

                @app.api_route("/ping", methods=["GET", "HEAD"])
                def ping():
                    return "pong"
            """,
            "app/__init__.py": "",
            "app/deps.py": """
                def get_current_user(): ...
                def verify_admin(): ...
            """,
            "app/routers/__init__.py": "",
            "app/routers/users.py": """
                from typing import Annotated
                from fastapi import APIRouter, Depends, Security
                from fastapi.security import OAuth2PasswordRequestForm
                from ..deps import get_current_user

                router = APIRouter(prefix="/users")

                @router.post("/token")
                def login(form: OAuth2PasswordRequestForm = Depends()):
                    return {}

                @router.get("/me")
                def me(user=Depends(get_current_user)):
                    return user

                @router.get("/{user_id}")
                def read(user_id: int, user: Annotated[dict, Depends(get_current_user)]):
                    return user

                @router.delete("/{user_id}", dependencies=[Security(lambda: None)])
                def remove(user_id: int):
                    return {}
            """,
            "app/routers/items.py": """
                from fastapi import APIRouter

                router = APIRouter()

                @router.get("/{item_id}")
                def read_item(item_id: int):
                    return {}
            """,
        },
    )
    routes = by_key(route_map(tmp_path))
    assert set(routes) == {
        ("GET", "/"),
        ("GET", "/ping"),
        ("HEAD", "/ping"),
        ("POST", "/v1/users/token"),
        ("GET", "/v1/users/me"),
        ("GET", "/v1/users/:user_id"),
        ("DELETE", "/v1/users/:user_id"),
        ("GET", "/v1/items/:item_id"),
    }
    assert all(r.framework == "fastapi" for r in routes.values())
    assert routes[("GET", "/")].auth is False
    assert routes[("POST", "/v1/users/token")].auth is False  # bare Depends() is a form
    assert routes[("GET", "/v1/users/me")].auth is True
    assert routes[("GET", "/v1/users/me")].middleware == ("get_current_user",)
    assert routes[("GET", "/v1/users/:user_id")].auth is True  # Annotated[..., Depends(...)]
    assert routes[("DELETE", "/v1/users/:user_id")].auth is True  # Security always counts
    assert routes[("GET", "/v1/items/:item_id")].auth is True  # include_router dependencies
    assert routes[("GET", "/v1/items/:item_id")].file == "app/routers/items.py"


def test_routes_fastapi_router_level_dependencies(tmp_path: Path) -> None:
    write(
        tmp_path,
        {
            "main.py": """
                from fastapi import APIRouter, Depends, FastAPI

                def get_current_user(): ...

                app = FastAPI()
                admin = APIRouter(prefix="/admin", dependencies=[Depends(get_current_user)])

                @admin.get("/stats")
                def stats():
                    return {}

                app.include_router(admin)
            """,
        },
    )
    [route] = route_map(tmp_path)
    assert (route.method, route.path, route.auth) == ("GET", "/admin/stats", True)


# --- Django ------------------------------------------------------------------------------------


def test_routes_django_includes_views_and_auth(tmp_path: Path) -> None:
    write(
        tmp_path,
        {
            "proj/__init__.py": "",
            "proj/settings.py": """
                ROOT_URLCONF = "proj.urls"
                MIDDLEWARE = ["django.middleware.security.SecurityMiddleware"]
            """,
            "proj/urls.py": """
                from django.contrib.auth.decorators import login_required
                from django.urls import include, path, re_path
                from shop import views as shop_views

                urlpatterns = [
                    path("", shop_views.home, name="home"),
                    path("shop/", include("shop.urls")),
                    path("reports/", login_required(shop_views.reports)),
                    re_path(r"^legacy/(?P<pk>[0-9]+)/$", shop_views.legacy),
                    path("health/", missing_module.health),
                ]
            """,
            "shop/__init__.py": "",
            "shop/urls.py": """
                from django.urls import path
                from . import views
                from .views import OrderView

                urlpatterns = [
                    path("orders/<int:pk>/", OrderView.as_view()),
                    path("cart/", views.cart),
                ]
            """,
            "shop/views.py": """
                from django.contrib.auth.decorators import login_required
                from django.contrib.auth.mixins import LoginRequiredMixin
                from django.views import View

                def home(request): ...
                def reports(request): ...
                def legacy(request, pk): ...

                @login_required
                def cart(request): ...

                class OrderView(LoginRequiredMixin, View):
                    def get(self, request, pk): ...
            """,
        },
    )
    routes = by_key(route_map(tmp_path))
    assert set(routes) == {
        ("ANY", "/"),
        ("ANY", "/shop/orders/:pk/"),
        ("ANY", "/shop/cart/"),
        ("ANY", "/reports/"),
        ("ANY", "/legacy/:pk/"),
        ("ANY", "/health/"),
    }
    assert all(r.framework == "django" for r in routes.values())
    assert routes[("ANY", "/")].auth is False
    assert routes[("ANY", "/")].file == "shop/views.py"  # the view, not urls.py
    assert routes[("ANY", "/shop/orders/:pk/")].auth is True
    assert routes[("ANY", "/shop/cart/")].auth is True
    assert routes[("ANY", "/reports/")].auth is True  # login_required(...) wrapper in urls.py
    assert routes[("ANY", "/legacy/:pk/")].auth is False
    assert routes[("ANY", "/health/")].auth is None  # view not found: can't tell
    assert routes[("ANY", "/health/")].file == "proj/urls.py"


def test_routes_django_rest_framework_router_and_defaults(tmp_path: Path) -> None:
    write(
        tmp_path,
        {
            "settings.py": """
                REST_FRAMEWORK = {
                    "DEFAULT_PERMISSION_CLASSES": [
                        "rest_framework.permissions.IsAuthenticated",
                    ],
                }
            """,
            "urls.py": """
                from django.urls import include, path
                from rest_framework.routers import DefaultRouter
                from api.views import UserViewSet, PublicViewSet, signup

                router = DefaultRouter()
                router.register(r"users", UserViewSet)
                router.register(r"public", PublicViewSet)

                urlpatterns = [
                    path("api/", include(router.urls)),
                    path("signup/", signup),
                ]
            """,
            "api/__init__.py": "",
            "api/views.py": """
                from rest_framework import viewsets
                from rest_framework.decorators import api_view, permission_classes
                from rest_framework.permissions import AllowAny

                class UserViewSet(viewsets.ModelViewSet):
                    pass

                class PublicViewSet(viewsets.ReadOnlyModelViewSet):
                    permission_classes = [AllowAny]

                @api_view(["POST"])
                @permission_classes([AllowAny])
                def signup(request): ...
            """,
        },
    )
    routes = by_key(route_map(tmp_path))
    assert set(routes) == {
        ("ANY", "/api/users/"),
        ("ANY", "/api/users/:pk/"),
        ("ANY", "/api/public/"),
        ("ANY", "/api/public/:pk/"),
        ("ANY", "/signup/"),
    }
    assert routes[("ANY", "/api/users/:pk/")].auth is True  # DEFAULT_PERMISSION_CLASSES
    assert routes[("ANY", "/api/users/:pk/")].middleware == ("DEFAULT_PERMISSION_CLASSES",)
    assert routes[("ANY", "/api/public/")].auth is False  # AllowAny overrides the default
    assert routes[("ANY", "/signup/")].auth is False


def test_routes_django_login_required_middleware_is_default(tmp_path: Path) -> None:
    write(
        tmp_path,
        {
            "settings.py": """
                MIDDLEWARE = ["django.contrib.auth.middleware.LoginRequiredMiddleware"]
            """,
            "urls.py": """
                from django.urls import path
                from views import dashboard, signup

                urlpatterns = [path("dashboard/", dashboard), path("signup/", signup)]
            """,
            "views.py": """
                from django.contrib.auth.decorators import login_not_required

                def dashboard(request): ...

                @login_not_required
                def signup(request): ...
            """,
        },
    )
    routes = by_key(route_map(tmp_path))
    assert routes[("ANY", "/dashboard/")].auth is True
    assert routes[("ANY", "/signup/")].auth is False


# --- robustness --------------------------------------------------------------------------------


def test_routes_python_skips_virtualenvs_excludes_and_bad_files(tmp_path: Path) -> None:
    flask_app = """
        from flask import Flask
        app = Flask(__name__)

        @app.route("/x")
        def x():
            return "x"
    """
    write(
        tmp_path,
        {
            "app.py": flask_app,
            "env1/pyvenv.cfg": "home = /usr/bin\n",
            "env1/lib/app.py": flask_app.replace("/x", "/from-venv"),
            ".venv/app.py": flask_app.replace("/x", "/from-dot-venv"),
            "vendor/app.py": flask_app.replace("/x", "/from-vendor"),
            "broken.py": "from flask import Flask\ndef (:\n",
        },
    )
    routes = route_map(tmp_path, exclude=["vendor"])
    assert [(r.method, r.path) for r in routes] == [("GET", "/x")]


def test_routes_python_and_express_routes_are_merged(tmp_path: Path) -> None:
    write(
        tmp_path,
        {
            "server.js": """
                const express = require("express");
                const app = express();
                app.get("/js", (req, res) => res.send("js"));
            """,
            "api/app.py": """
                from fastapi import FastAPI
                app = FastAPI()

                @app.get("/py")
                def py():
                    return {}
            """,
        },
    )
    routes = route_map(tmp_path)
    assert [(r.path, r.framework, r.file) for r in routes] == [
        ("/js", "express", "server.js"),
        ("/py", "fastapi", "api/app.py"),
    ]


# --- handler parameters for ZAP seeds (FX-106) -------------------------------------------------


def test_handler_params_flask_query_form_and_json() -> None:
    source = textwrap.dedent(
        """
        @app.route("/search", methods=["GET", "POST"])
        def search():
            q = request.args.get("q")
            page = request.args["page"]
            tags = request.args.getlist("tag")
            name = request.form.get("name")
            data = request.get_json()
            email = data["email"]
            age = request.get_json().get("age")
            other = something.get("ignored")
            return q
        """
    )
    found = handler_params(source, 2, "flask")
    assert found.query == ["q", "page", "tag"]
    assert found.form_body == ["name"]
    assert found.json_body == ["email", "age"]
    assert handler_params(source, 99, "flask") == HandlerParams()  # no handler on that line
    assert handler_params("def (:", 1, "flask") == HandlerParams()  # unparsable


def test_handler_params_django_function_and_class_views() -> None:
    source = textwrap.dedent(
        """
        def search(request):
            term = request.GET.get("term")
            payload = json.loads(request.body)
            return payload["filter"]

        class OrderView(View):
            def post(self, request):
                qty = request.POST["qty"]
                return qty
        """
    )
    found = handler_params(source, 2, "django")
    assert (found.query, found.json_body) == (["term"], ["filter"])
    assert handler_params(source, 7, "django").form_body == ["qty"]


def test_handler_params_fastapi_signature() -> None:
    source = textwrap.dedent(
        """
        class Item(BaseModel):
            name: str
            price: float

        @router.post("/items/{item_id}")
        async def create(
            item_id: int,
            item: Item,
            q: str | None = None,
            limit: int = Query(10),
            tags: Annotated[list[str], Query()] = [],
            note: str = Form(...),
            user=Depends(get_current_user),
            token: Annotated[str, Header()] = "",
            request: Request = None,
        ):
            extra = await request.json()
            return extra["flag"]
        """
    )
    found = handler_params(source, 6, "fastapi", "/items/:item_id")
    assert found.query == ["q", "limit", "tags"]
    assert found.json_body == ["name", "price", "flag"]
    assert found.form_body == ["note"]


def test_route_seeds_use_python_params_and_form_encoding() -> None:
    seeds = {(s.method, s.path): s for s in route_seeds([FLASK_DEMO], include_unsafe=True)}
    assert ("GET", "/tools/ping?host=1") in seeds
    assert ("GET", "/users/search?q=1") in seeds
    login = seeds[("POST", "/login")]
    assert (login.body, login.content_type) == (
        "username=1&password=1",
        "application/x-www-form-urlencoded",
    )
    safe_only = route_seeds([FLASK_DEMO])
    assert {s.method for s in safe_only} == {"GET"}


# --- aiohttp and Tornado (FX-109) ----------------------------------------------------------------

PY_ASYNC = REPO / "tests" / "fixtures" / "routes" / "py-async"


def test_routes_python_aiohttp_tables_views_subapps_and_middleware() -> None:
    routes = by_key([r for r in route_map(PY_ASYNC) if r.framework == "aiohttp"])
    assert set(routes) == {
        ("GET", "/"),
        ("POST", "/orders/:id"),
        ("GET", "/items"),
        ("POST", "/items"),
        ("GET", "/search"),
        ("GET", "/health"),
        ("GET", "/admin/stats"),
    }
    assert routes[("GET", "/")].auth is False
    assert routes[("POST", "/orders/:id")].auth is True  # await check_authorized(request)
    assert routes[("GET", "/admin/stats")].auth is True  # sub-app middlewares=[auth_middleware]
    assert routes[("GET", "/admin/stats")].middleware == ("auth_middleware",)
    assert routes[("GET", "/admin/stats")].file == "aio/admin.py"
    assert routes[("GET", "/health")].line == routes[("GET", "/search")].line  # same handler


def test_routes_python_tornado_handlers_methods_and_auth() -> None:
    routes = by_key([r for r in route_map(PY_ASYNC) if r.framework == "tornado"])
    assert set(routes) == {
        ("GET", "/"),
        ("GET", "/profile"),
        ("POST", "/profile"),
        ("GET", "/admin/users/:arg1"),
        ("ANY", "/files/:path"),
    }
    assert routes[("GET", "/")].auth is False
    assert routes[("GET", "/profile")].auth is True  # @tornado.web.authenticated
    assert routes[("POST", "/profile")].auth is False
    assert routes[("GET", "/admin/users/:arg1")].auth is True  # base class prepare() check
    assert routes[("ANY", "/files/:path")].auth is False  # StaticFileHandler


def test_routes_python_tornado_and_aiohttp_paths() -> None:
    from flawx.checks.code.routes_python import aiohttp_path, tornado_path

    assert aiohttp_path("/orders/{id:\\d+}/{name}") == "/orders/:id/:name"
    assert tornado_path(r"^/user/(?P<id>\d+)/?$") == "/user/:id"
    assert tornado_path(r"/a/(\d+)/b/([^/]+)") == "/a/:arg1/b/:arg2"
    assert tornado_path(r"/") == "/"


def test_routes_python_aiohttp_tornado_seed_params() -> None:
    seeds = {(s.method, s.path): s for s in route_seeds([PY_ASYNC], include_unsafe=True)}
    assert ("GET", "/search?q=1") in seeds  # request.query.get("q")
    assert seeds[("POST", "/orders/1")].body == "item=1"  # form = await request.post()
    assert ("GET", "/?name=1") in seeds  # Tornado get_argument on GET → query
    assert seeds[("POST", "/profile")].body == "bio=1"  # get_body_argument → form
