const serialize = require("node-serialize");
const serializeJs = require("serialize-javascript");
const yaml = require("js-yaml");

app.get("/profile", (req, res) => {
  const cookie = Buffer.from(req.cookies.profile, "base64").toString();
  // ruleid: fx-js-009-unsafe-deserialization
  const obj = serialize.unserialize(cookie);
  res.json(obj);
});

app.post("/restore", (req, res) => {
  // ruleid: fx-js-009-unsafe-deserialization
  const state = require("node-serialize").unserialize(req.body.state);
  res.json(state);
});

function roundTrip(data) {
  const s = serializeJs(data);
  // ruleid: fx-js-009-unsafe-deserialization
  return eval("(" + s + ")");
}

app.post("/config", (req, res) => {
  // ruleid: fx-js-009-unsafe-deserialization
  const cfg = yaml.unsafeLoad(req.body.yaml);
  res.json(cfg);
});

app.post("/config2", (req, res) => {
  // ruleid: fx-js-009-unsafe-deserialization
  const cfg = yaml.load(req.body.yaml, { schema: yaml.DEFAULT_FULL_SCHEMA });
  res.json(cfg);
});

app.post("/ok-json", (req, res) => {
  // ok: fx-js-009-unsafe-deserialization
  const obj = JSON.parse(req.body.state);
  res.json(obj);
});

app.post("/ok-yaml", (req, res) => {
  // ok: fx-js-009-unsafe-deserialization
  const cfg = yaml.load(req.body.yaml);
  res.json(cfg);
});

app.post("/ok-yaml-safe", (req, res) => {
  // ok: fx-js-009-unsafe-deserialization
  const cfg = yaml.load(req.body.yaml, { schema: yaml.JSON_SCHEMA });
  res.json(cfg);
});

function okSerializeOnly(data) {
  // ok: fx-js-009-unsafe-deserialization
  return `<script>window.__STATE__ = ${serializeJs(data, { isJSON: true })}</script>`;
}
