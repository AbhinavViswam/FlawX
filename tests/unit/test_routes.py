"""Express/Next.js route map (FX-064). Builds small projects in tmp_path; no tools, no network."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from flawx.checks.code.routes import Route, express_routes, next_routes, route_map
from flawx.cli import app

REPO = Path(__file__).resolve().parents[2]
DEMO = REPO / "demo" / "vulnerable-express"


def write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def by_key(routes: list[Route]) -> dict[str, Route]:
    return {f"{r.method} {r.path}": r for r in routes}


def test_routes_demo_app() -> None:
    routes = by_key(route_map(DEMO))
    assert set(routes) == {
        "POST /login",
        "GET /me",
        "POST /tools/calc",
        "GET /tools/ping",
        "GET /users",
        "GET /users/:id",
    }
    assert routes["GET /me"].auth is True and routes["GET /me"].middleware == ("auth.requireUser",)
    assert routes["GET /users/:id"].auth is False  # the demo's IDOR route is open
    assert routes["GET /users/:id"].file == "src/routes/users.js"
    assert routes["GET /tools/ping"].line == 6


def test_routes_express_mounts_middleware_and_global_auth(tmp_path: Path) -> None:
    write(
        tmp_path,
        "app.js",
        'const express = require("express");\n'
        'const admin = require("./routes/admin");\n'
        'import api from "./api/index.js";\n'
        "const app = express();\n"
        'app.get("/health", (req, res) => res.send("ok"));\n'
        'app.use("/admin", requireAdmin, admin);\n'
        'app.use("/api", api);\n'
        'const cache = new Map(); cache.get("key");\n'
        'res.get("Content-Type");\n',
    )
    write(
        tmp_path,
        "routes/admin.js",
        'const router = require("express").Router();\n'
        'router.delete("/users/:id", (req, res) => {});\n'
        "module.exports = router;\n",
    )
    write(
        tmp_path,
        "api/index.js",
        "const router = express.Router();\n"
        'router.get("/public", (req, res) => {});\n'
        'router.use(passport.authenticate("jwt"));\n'
        'router.post("/orders", validate(schema), (req, res) => {});\n'
        "export default router;\n",
    )
    write(tmp_path, "node_modules/x/index.js", 'app.get("/hidden", h);\n')
    routes = by_key(express_routes(tmp_path))
    assert set(routes) == {
        "GET /health",
        "DELETE /admin/users/:id",
        "GET /api/public",
        "POST /api/orders",
    }
    assert routes["GET /health"].auth is False
    assert routes["DELETE /admin/users/:id"].auth is True
    assert routes["DELETE /admin/users/:id"].middleware == ("requireAdmin",)
    assert routes["GET /api/public"].auth is False  # before router.use(passport...)
    assert routes["POST /api/orders"].auth is True


def test_routes_next_app_and_pages_router(tmp_path: Path) -> None:
    write(
        tmp_path,
        "app/(shop)/api/orders/[id]/route.ts",
        "export async function GET(req: Request) { return Response.json({}); }\n"
        "export const DELETE = async () => { const s = await getServerSession(); };\n",
    )
    write(tmp_path, "app/api/webhook/route.js", "export async function POST(req) { return 1; }\n")
    write(tmp_path, "app/page.tsx", "export default function Page() {}\n")
    write(tmp_path, "src/pages/api/users/[...slug].ts", "export default function h(req, res) {}\n")
    write(tmp_path, "src/pages/api/index.ts", "export default function h(req, res) {}\n")
    write(tmp_path, "src/pages/about.tsx", "export default function About() {}\n")
    routes = by_key(next_routes(tmp_path))
    assert set(routes) == {
        "GET /api/orders/:id",
        "DELETE /api/orders/:id",
        "POST /api/webhook",
        "ANY /api/users/:slug*",
        "ANY /api",
    }
    assert routes["DELETE /api/orders/:id"].auth is True  # the file checks a session
    assert routes["DELETE /api/orders/:id"].line == 2
    assert routes["POST /api/webhook"].auth is False
    assert routes["ANY /api"].framework == "next-pages"


def test_routes_cli_table_json_and_filter() -> None:
    runner = CliRunner()
    table = runner.invoke(app, ["routes", str(DEMO)], terminal_width=200)
    assert table.exit_code == 0 and "/users/:id" in table.output
    assert "5 route(s) with no auth check found" in table.output
    data = json.loads(runner.invoke(app, ["routes", str(DEMO), "-u", "--json"]).output)
    assert {r["path"] for r in data} == {
        "/login",
        "/tools/calc",
        "/tools/ping",
        "/users",
        "/users/:id",
    }
    assert all(r["auth"] is False for r in data)


def test_routes_cli_bad_path(tmp_path: Path) -> None:
    result = CliRunner().invoke(app, ["routes", str(tmp_path / "missing")])
    assert result.exit_code == 2
    empty = CliRunner().invoke(app, ["routes", str(tmp_path)])
    assert empty.exit_code == 0 and "No routes found." in empty.output
