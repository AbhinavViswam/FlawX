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
