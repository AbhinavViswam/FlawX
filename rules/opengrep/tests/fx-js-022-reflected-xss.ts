const express = require("express");
const escapeHtml = require("escape-html");
const app = express();

app.get("/hello", (req, res) => {
  // ruleid: fx-js-022-reflected-xss
  res.send("<h1>Hello " + req.query.name + "</h1>");
});

app.get("/search", function (req, res) {
  const q = req.query.q;
  // ruleid: fx-js-022-reflected-xss
  res.send(`<p>No results for ${q}</p>`);
});

app.get("/user/:id", (req, res) => {
  // ruleid: fx-js-022-reflected-xss
  res.status(404).send("User " + req.params.id + " not found");
});

app.post("/comment", (req, res) => {
  res.write("<div>");
  // ruleid: fx-js-022-reflected-xss
  res.write(req.body.comment);
  res.end("</div>");
});

app.get("/echo", (req, res) => {
  // ruleid: fx-js-022-reflected-xss
  res.end(req.query.msg);
});

// --- safe cases ---

app.get("/hello2", (req, res) => {
  // ok: fx-js-022-reflected-xss
  res.send("<h1>Hello " + escapeHtml(req.query.name) + "</h1>");
});

app.get("/api/search", (req, res) => {
  // ok: fx-js-022-reflected-xss
  res.json({ query: req.query.q });
});

app.post("/api/echo", (req, res) => {
  // ok: fx-js-022-reflected-xss
  res.send(req.body);
});

app.get("/plain", (req, res) => {
  res.type("text/plain");
  // ok: fx-js-022-reflected-xss
  res.send("You searched for " + req.query.q);
});

app.get("/plain2", (req, res) => {
  // ok: fx-js-022-reflected-xss
  res.type("txt").send(req.query.q);
});

app.get("/page/:n", (req, res) => {
  const n = parseInt(req.params.n, 10);
  // ok: fx-js-022-reflected-xss
  res.send("Page " + n);
});

app.get("/static", (req, res) => {
  // ok: fx-js-022-reflected-xss
  res.send("<h1>Welcome</h1>");
});

const fs = require("fs");
app.post("/upload", (req, res) => {
  const out = fs.createWriteStream("/tmp/x");
  // ok: fx-js-022-reflected-xss
  out.write(req.body.data);
  res.sendStatus(204);
});

// --- Fastify, Koa and NestJS input styles (FX-111) ---
fastify.get("/fastify-hello", async (request, reply) => {
  // ruleid: fx-js-022-reflected-xss
  reply.type("text/html").send("<h1>Hello " + request.query.name + "</h1>");
});

fastify.get("/fastify-plain", async (request, reply) => {
  // ok: fx-js-022-reflected-xss
  reply.type("text/plain").send("Hello " + request.query.name);
});

router.get("/koa-hello", async (ctx) => {
  // ruleid: fx-js-022-reflected-xss
  ctx.body = `<h1>Hello ${ctx.query.name}</h1>`;
});

router.get("/koa-json", async (ctx) => {
  // ok: fx-js-022-reflected-xss
  ctx.body = { name: ctx.query.name };
});

@Controller("greet")
export class GreetController {
  @Get()
  hello(@Query("name") name: string) {
    // ruleid: fx-js-022-reflected-xss
    return "<h1>Hello " + name + "</h1>";
  }

  @Get("json")
  json(@Query("name") name: string) {
    // ok: fx-js-022-reflected-xss
    return { greeting: name };
  }
}
