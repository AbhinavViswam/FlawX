const Koa = require("koa");
const jwt = require("koa-jwt");
const publicRouter = require("./routes/public");
const apiRouter = require("./routes/api");
const app = new Koa();
app.use(publicRouter.routes());
app.use(jwt({ secret: process.env.JWT_SECRET }));
app.use(apiRouter.routes());
app.listen(3000);
