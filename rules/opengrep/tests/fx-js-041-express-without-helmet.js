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

// --- Fastify, Koa and NestJS (FX-110) ---
function fastifyNoHelmet() {
  // ruleid: fx-js-041-express-without-helmet
  const server = require("fastify")({ logger: true });
  server.get("/", async () => "hi");
}

function fastifyWithHelmet() {
  // ok: fx-js-041-express-without-helmet
  const server = require("fastify")();
  server.register(require("@fastify/helmet"));
}

function koaNoHelmet() {
  // ruleid: fx-js-041-express-without-helmet
  const koa = new Koa();
  koa.use(router.routes());
}

function koaWithHelmet() {
  // ok: fx-js-041-express-without-helmet
  const koa = new Koa();
  koa.use(helmet());
}

async function nestNoHelmet() {
  // ruleid: fx-js-041-express-without-helmet
  const nest = await NestFactory.create(AppModule);
  await nest.listen(3000);
}

async function nestWithHelmet() {
  // ok: fx-js-041-express-without-helmet
  const nest = await NestFactory.create(AppModule);
  nest.use(helmet());
  await nest.listen(3000);
}

function fastifyOtherPluginsOnly() {
  // ruleid: fx-js-041-express-without-helmet
  const server = require("fastify")({ logger: true });
  server.register(require("@fastify/cors"), { origin: ["https://app.example.com"] });
}

async function fastifyImportedHelmet() {
  // ok: fx-js-041-express-without-helmet
  const server = Fastify();
  await server.register(helmet, { global: true });
}
