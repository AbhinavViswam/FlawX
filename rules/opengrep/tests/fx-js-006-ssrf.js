const axios = require("axios");
const http = require("http");
const got = require("got");

const ALLOWED_HOSTS = ["api.example.com"];

app.get("/proxy", async (req, res) => {
  // ruleid: fx-js-006-ssrf
  const r = await fetch(req.query.url);
  res.send(await r.text());
});

app.post("/webhook-test", async (req, res) => {
  // ruleid: fx-js-006-ssrf
  const r = await axios.post(req.body.callbackUrl, { ping: true });
  res.json(r.data);
});

app.get("/avatar", async (req, res) => {
  const target = "http://" + req.query.host + "/avatar.png";
  // ruleid: fx-js-006-ssrf
  const r = await got(target);
  res.send(r.body);
});

app.get("/status", (req, res) => {
  // ruleid: fx-js-006-ssrf
  http.get(`${req.query.base}/health`, (r) => r.pipe(res));
});

app.get("/cfg", async (req, res) => {
  // ruleid: fx-js-006-ssrf
  const r = await axios({ method: "get", url: req.query.url });
  res.json(r.data);
});

app.get("/ok-fixed-host", async (req, res) => {
  // ok: fx-js-006-ssrf
  const r = await fetch("https://api.example.com/users/" + req.params.id);
  res.json(await r.json());
});

app.get("/ok-fixed-host-template", async (req, res) => {
  // ok: fx-js-006-ssrf
  const r = await axios.get(`https://api.example.com/items/${req.params.id}`);
  res.json(r.data);
});

app.get("/ok-allowlist", async (req, res) => {
  const host = req.query.host;
  if (!ALLOWED_HOSTS.includes(host)) {
    return res.status(400).end();
  }
  // ok: fx-js-006-ssrf
  const r = await fetch(host);
  res.send(await r.text());
});

app.get("/ok-constant", async (req, res) => {
  // ok: fx-js-006-ssrf
  const r = await fetch("https://status.example.com/health");
  res.send(await r.text());
});
