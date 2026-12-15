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

// --- Fastify, Koa and NestJS input styles (FX-111) ---
fastify.get("/fastify-file", async (request, reply) => {
  // ruleid: fx-js-005-path-traversal
  return fs.readFileSync("uploads/" + request.query.name);
});

router.get("/koa-file/:name", async (ctx) => {
  // ruleid: fx-js-005-path-traversal
  ctx.body = fs.createReadStream(path.join("uploads", ctx.params.name));
});

router.post("/koa-upload", async (ctx) => {
  // ruleid: fx-js-005-path-traversal
  fs.writeFileSync("uploads/" + ctx.request.body.filename, "x");
});

@Controller("files")
export class FilesController {
  @Get(":name")
  read(@Param("name") name: string, @Query() query: any) {
    // ruleid: fx-js-005-path-traversal
    const a = fs.readFileSync("uploads/" + name);
    // ruleid: fx-js-005-path-traversal
    const b = fs.readFileSync(query.file);
    return [a, b];
  }

  @Get("safe/:name")
  safe(@Param("name") name: string) {
    // ok: fx-js-005-path-traversal
    return fs.readFileSync(path.join("uploads", path.basename(name)));
  }

  helper(name: string) {
    // ok: fx-js-005-path-traversal
    return fs.readFileSync("uploads/" + name);
  }
}
