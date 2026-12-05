const express = require("express");
const helmet = require("helmet");

function plainApp() {
  // ruleid: fx-js-041-express-without-helmet
  const app = express();
  app.use(express.json());
  app.get("/", (req, res) => res.send("hi"));
  return app;
}

function adminApp() {
  // ruleid: fx-js-041-express-without-helmet
  const admin = require("express")();
  admin.disable("x-powered-by");
  admin.listen(4000);
}

function securedApp() {
  // ok: fx-js-041-express-without-helmet
  const app = express();
  app.use(helmet());
  app.get("/", (req, res) => res.send("hi"));
  return app;
}

function partlySecured() {
  // ok: fx-js-041-express-without-helmet
  const app = express();
  app.use(express.json());
  if (process.env.NODE_ENV === "production") {
    app.use(helmet.hsts({ maxAge: 31536000 }));
  }
  return app;
}

function middlewareList() {
  // ok: fx-js-041-express-without-helmet
  const app = express();
  const security = [helmet({ contentSecurityPolicy: false })];
  app.use(security);
  return app;
}

function routerOnly() {
  // ok: fx-js-041-express-without-helmet
  const router = express.Router();
  router.get("/", (req, res) => res.send("ok"));
  return router;
}
