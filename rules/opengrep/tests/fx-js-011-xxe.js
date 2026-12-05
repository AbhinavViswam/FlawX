const libxmljs = require("libxmljs");
const libxml = require("libxmljs2");

app.post("/import", (req, res) => {
  // ruleid: fx-js-011-xxe
  const doc = libxmljs.parseXml(req.body, { noent: true });
  res.send(doc.root().text());
});

app.post("/import2", (req, res) => {
  // ruleid: fx-js-011-xxe
  const doc = libxml.parseXmlString(req.body.xml, { noblanks: true, noent: true });
  res.send(doc.toString());
});

app.post("/import3", (req, res) => {
  const opts = { dtdload: true, noblanks: true };
  // ruleid: fx-js-011-xxe
  const doc = libxmljs.parseXml(req.body, opts);
  res.send(doc.toString());
});

app.post("/ok-default", (req, res) => {
  // ok: fx-js-011-xxe
  const doc = libxmljs.parseXml(req.body);
  res.send(doc.toString());
});

app.post("/ok-explicit", (req, res) => {
  // ok: fx-js-011-xxe
  const doc = libxmljs.parseXmlString(req.body, { noent: false, noblanks: true });
  res.send(doc.toString());
});
