const escapeStringRegexp = require("escape-string-regexp");
const _ = require("lodash");

app.get("/search", (req, res) => {
  // ruleid: fx-js-010-regex-dos
  const re = new RegExp(req.query.q, "i");
  res.json(items.filter((i) => re.test(i.name)));
});

app.post("/validate", (req, res) => {
  const pattern = "^" + req.body.pattern + "$";
  // ruleid: fx-js-010-regex-dos
  const ok = RegExp(pattern).test(req.body.value);
  res.json({ ok });
});

app.get("/ok-escaped", (req, res) => {
  // ok: fx-js-010-regex-dos
  const re = new RegExp(escapeStringRegexp(req.query.q), "i");
  res.json(items.filter((i) => re.test(i.name)));
});

app.get("/ok-lodash", (req, res) => {
  // ok: fx-js-010-regex-dos
  const re = new RegExp(_.escapeRegExp(req.query.q));
  res.json(items.filter((i) => re.test(i.name)));
});

app.get("/ok-manual", (req, res) => {
  const safe = req.query.q.replace(/[.*+?^$(){}|\\[\]]/g, "\\$&");
  // ok: fx-js-010-regex-dos
  const re = new RegExp(safe);
  res.json(items.filter((i) => re.test(i.name)));
});

app.get("/ok-constant", (req, res) => {
  // ok: fx-js-010-regex-dos
  const re = new RegExp("^[a-z0-9_]+$");
  res.json({ ok: re.test(req.query.name) });
});

app.get("/unesc", (req, res) => {
  // ruleid: fx-js-010-regex-dos
  const re = new RegExp(unescape(req.query.q));
  res.json({ ok: re.test("x") });
});
