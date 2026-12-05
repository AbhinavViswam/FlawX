const fs = require("fs");
const path = require("path");

const ROOT = path.resolve(__dirname, "uploads");

app.get("/file", (req, res) => {
  // ruleid: fx-js-005-path-traversal
  const data = fs.readFileSync("uploads/" + req.query.name, "utf8");
  res.send(data);
});

app.get("/download/:name", (req, res) => {
  const full = path.join(__dirname, "uploads", req.params.name);
  // ruleid: fx-js-005-path-traversal
  res.download(full);
});

app.get("/view", (req, res) => {
  // ruleid: fx-js-005-path-traversal
  res.sendFile(path.resolve(ROOT, req.query.file));
});

app.delete("/file", async (req, res) => {
  // ruleid: fx-js-005-path-traversal
  await fs.promises.unlink(`${ROOT}/${req.body.name}`);
  res.sendStatus(204);
});

app.get("/stream", (req, res) => {
  const p = req.query.path;
  // ruleid: fx-js-005-path-traversal
  fs.createReadStream(p).pipe(res);
});

app.get("/ok-basename", (req, res) => {
  const name = path.basename(req.query.name);
  // ok: fx-js-005-path-traversal
  res.sendFile(path.join(ROOT, name));
});

app.get("/ok-root", (req, res) => {
  // ok: fx-js-005-path-traversal
  res.sendFile(req.params.name, { root: ROOT });
});

app.get("/ok-contained", (req, res) => {
  const full = path.resolve(ROOT, req.query.name);
  if (!full.startsWith(ROOT + path.sep)) {
    return res.status(400).send("bad path");
  }
  // ok: fx-js-005-path-traversal
  res.sendFile(full);
});

app.get("/ok-constant", (req, res) => {
  // ok: fx-js-005-path-traversal
  const data = fs.readFileSync(path.join(__dirname, "public", "index.html"), "utf8");
  res.send(data);
});
