const _ = require("lodash");
const express = require("express");
const app = express();

const settings = {};
const store = {};

app.post("/settings", (req, res) => {
  // ruleid: fx-js-012-prototype-pollution
  _.merge(settings, req.body);
  res.json(settings);
});

app.post("/prefs", (req, res) => {
  const defaults = { theme: "light" };
  // ruleid: fx-js-012-prototype-pollution
  const prefs = _.defaultsDeep({}, req.body.prefs, defaults);
  res.json(prefs);
});

app.post("/profile", function (req, res) {
  const input = req.body;
  // ruleid: fx-js-012-prototype-pollution
  _.mergeWith(store, input, (a, b) => undefined);
  res.sendStatus(204);
});

app.post("/set", (req, res) => {
  // ruleid: fx-js-012-prototype-pollution
  _.set(store, req.body.path, req.body.value);
  res.sendStatus(204);
});

app.post("/nested", (req, res) => {
  const { section, key, value } = req.body;
  // ruleid: fx-js-012-prototype-pollution
  store[section][key] = value;
  res.sendStatus(204);
});

app.get("/touch/:id", (req, res) => {
  // ruleid: fx-js-012-prototype-pollution
  store[req.params.id].lastSeen = Date.now();
  res.sendStatus(204);
});

// --- safe cases ---

app.post("/settings2", (req, res) => {
  // ok: fx-js-012-prototype-pollution
  _.merge(settings, { theme: "dark" });
  res.json(settings);
});

app.post("/set2", (req, res) => {
  // ok: fx-js-012-prototype-pollution
  _.set(store, "user.name", req.body.name);
  res.sendStatus(204);
});

app.post("/nested2", (req, res) => {
  const { section, key, value } = req.body;
  if (section === "__proto__" || section === "constructor") {
    return res.sendStatus(400);
  }
  // ok: fx-js-012-prototype-pollution
  store[section][key] = value;
  res.sendStatus(204);
});

app.post("/single", (req, res) => {
  // ok: fx-js-012-prototype-pollution
  store[req.body.key] = req.body.value;
  res.sendStatus(204);
});

app.post("/clone", (req, res) => {
  // ok: fx-js-012-prototype-pollution
  const copy = _.merge(req.body);
  res.json(copy);
});

function internal(a, b) {
  // ok: fx-js-012-prototype-pollution
  return _.merge({}, a, b);
}
