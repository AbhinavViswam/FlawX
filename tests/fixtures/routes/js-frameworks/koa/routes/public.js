const Router = require("@koa/router");
const router = new Router({ prefix: "/public" });
router.get("/ping", async (ctx) => { ctx.body = "pong"; });
router.get("login-page", "/login", async (ctx) => { ctx.body = "login"; });
module.exports = router;
