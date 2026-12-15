const express = require("express");
const app = express();

app.get("/users/:id", async (req, res) => {
  try {
    const user = await db.query("SELECT * FROM users WHERE id = $1", [req.params.id]);
    res.json(user);
  } catch (err) {
    // ruleid: fx-js-043-error-details-sent-to-client
    res.status(500).send(err.stack);
  }
});

app.get("/orders", (req, res) => {
  db.query("SELECT * FROM orders", (err, rows) => {
    if (err) {
      // ruleid: fx-js-043-error-details-sent-to-client
      return res.status(500).json(err);
    }
    res.json(rows);
  });
});

app.post("/items", (req, res) => {
  createItem(req.body)
    .then((item) => res.json(item))
    // ruleid: fx-js-043-error-details-sent-to-client
    .catch((e) => res.status(500).json({ error: e }));
});

app.get("/debug", async (req, res) => {
  try {
    await work();
  } catch (e) {
    // ruleid: fx-js-043-error-details-sent-to-client
    res.send(`<pre>${e.stack}</pre>`);
  }
});

app.use(function (err, req, res, next) {
  // ruleid: fx-js-043-error-details-sent-to-client
  res.status(500).send(err);
});

// --- safe cases ---

app.get("/safe", async (req, res) => {
  try {
    await work();
  } catch (err) {
    logger.error(err);
    // ok: fx-js-043-error-details-sent-to-client
    res.status(500).json({ error: "Internal server error" });
  }
});

app.post("/validate", async (req, res) => {
  try {
    validate(req.body);
  } catch (err) {
    // ok: fx-js-043-error-details-sent-to-client
    res.status(400).json({ error: err.message });
  }
});

app.use((err, req, res, next) => {
  // ok: fx-js-043-error-details-sent-to-client
  res.status(500).json({
    message: "Something went wrong",
    stack: process.env.NODE_ENV === "production" ? undefined : err.stack,
  });
});

app.use((err, req, res, next) => {
  if (process.env.NODE_ENV !== "production") {
    // ok: fx-js-043-error-details-sent-to-client
    return res.status(500).send(err.stack);
  }
  res.sendStatus(500);
});

app.get("/list", (req, res) => {
  items.forEach((item) => {
    // ok: fx-js-043-error-details-sent-to-client
    res.write(item);
  });
  res.end();
});

app.get("/result", (req, res) => {
  const error = "Not found";
  // ok: fx-js-043-error-details-sent-to-client
  res.status(404).send(error);
});

// --- Fastify and Koa (FX-110) ---
fastify.get("/fastify-items", async (request, reply) => {
  try {
    return await db.items();
  } catch (err) {
    // ruleid: fx-js-043-error-details-sent-to-client
    reply.code(500).send({ error: err });
  }
});

fastify.setErrorHandler((error, request, reply) => {
  // ruleid: fx-js-043-error-details-sent-to-client
  reply.code(500).send({ message: "failed", stack: error.stack });
});

router.get("/koa-items", async (ctx) => {
  try {
    ctx.body = await db.items();
  } catch (err) {
    ctx.status = 500;
    // ruleid: fx-js-043-error-details-sent-to-client
    ctx.body = { error: err };
  }
});

router.get("/koa-safe", async (ctx) => {
  try {
    ctx.body = await db.items();
  } catch (err) {
    // ok: fx-js-043-error-details-sent-to-client
    ctx.body = { error: "Something went wrong" };
  }
});
