const express = require("express");
const User = require("./models/user");
const { PrismaClient } = require("@prisma/client");
const prisma = new PrismaClient();
const router = express.Router();

router.post("/users", async (req, res) => {
  // ruleid: fx-js-044-mass-assignment
  const user = await User.create(req.body);
  res.json(user);
});

router.post("/users/v2", async (req, res) => {
  // ruleid: fx-js-044-mass-assignment
  const user = new User(req.body);
  await user.save();
  res.json(user);
});

router.put("/users/:id", async (req, res) => {
  // ruleid: fx-js-044-mass-assignment
  const user = await User.findByIdAndUpdate(req.params.id, req.body, { new: true });
  res.json(user);
});

router.patch("/users/:id", async (req, res) => {
  // ruleid: fx-js-044-mass-assignment
  await User.updateOne({ _id: req.params.id }, { $set: req.body });
  // ruleid: fx-js-044-mass-assignment
  await User.update(req.body, { where: { id: req.params.id } });
  res.sendStatus(204);
});

router.post("/posts", async (req, res) => {
  // ruleid: fx-js-044-mass-assignment
  const post = await prisma.post.create({ data: req.body });
  // ruleid: fx-js-044-mass-assignment
  await prisma.user.update({ where: { id: req.user.id }, data: { ...req.body, updatedAt: new Date() } });
  // ruleid: fx-js-044-mass-assignment
  await User.create({ ...req.body, createdBy: req.user.id });
  res.json(post);
});

router.put("/profile", async (req, res) => {
  const doc = await User.findById(req.user.id);
  // ruleid: fx-js-044-mass-assignment
  Object.assign(doc, req.body);
  await doc.save();
  res.json(doc);
});

router.post("/safe", async (req, res) => {
  const { name, email } = req.body;
  // ok: fx-js-044-mass-assignment
  const user = await User.create({ name, email });
  // ok: fx-js-044-mass-assignment
  await prisma.post.create({ data: { title: req.body.title, authorId: req.user.id } });
  // ok: fx-js-044-mass-assignment
  await User.findByIdAndUpdate(req.user.id, { name: req.body.name });
  // ok: fx-js-044-mass-assignment
  const params = new URLSearchParams(req.body);
  // ok: fx-js-044-mass-assignment
  const proto = Object.create(req.body);
  // ok: fx-js-044-mass-assignment
  const opts = Object.assign({}, req.body);
  res.json({ user, params, proto, opts });
});

// --- Koa and NestJS (FX-110) ---
router.post("/koa-users", async (ctx) => {
  // ruleid: fx-js-044-mass-assignment
  ctx.body = await User.create(ctx.request.body);
});

async function nestBootstrap(app) {
  // ruleid: fx-js-044-mass-assignment
  app.useGlobalPipes(new ValidationPipe());
  // ruleid: fx-js-044-mass-assignment
  app.useGlobalPipes(new ValidationPipe({ transform: true }));
  // ok: fx-js-044-mass-assignment
  app.useGlobalPipes(new ValidationPipe({ whitelist: true, forbidNonWhitelisted: true }));
}
