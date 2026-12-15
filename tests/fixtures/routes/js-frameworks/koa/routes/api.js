const Router = require("@koa/router");
const router = new Router();
router.prefix("/api");
router.get("/orders/:id", async (ctx) => { ctx.body = { id: ctx.params.id, q: ctx.query.expand }; });
router.post("/orders", async (ctx) => { ctx.body = ctx.request.body.item; });
module.exports = router;
