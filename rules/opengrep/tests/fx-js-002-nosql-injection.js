const User = require("./models/user");

async function login(req, res) {
  // ruleid: fx-js-002-nosql-injection
  const user = await User.findOne({ username: req.body.username, password: req.body.password });
  res.json(user);
}

async function search(req, res) {
  // ruleid: fx-js-002-nosql-injection
  const rows = await db.collection("items").find(req.query).toArray();
  res.json(rows);
}

async function remove(req, res) {
  const filter = req.body.filter;
  // ruleid: fx-js-002-nosql-injection
  await db.collection("items").deleteMany(filter);
  res.sendStatus(204);
}

async function whereClause(req, res) {
  const where = "this.name == '" + req.query.name + "'";
  // ruleid: fx-js-002-nosql-injection
  const rows = await db.collection("users").aggregate([{ $match: { $where: where } }]);
  res.json(rows);
}

async function update(req, res) {
  // ruleid: fx-js-002-nosql-injection
  await User.updateOne({ _id: req.params.id }, { $set: { name: "x" } });
  res.sendStatus(204);
}

async function okCoerced(req, res) {
  // ok: fx-js-002-nosql-injection
  const user = await User.findOne({ username: String(req.body.username) });
  res.json(user);
}

async function okConstant(req, res) {
  // ok: fx-js-002-nosql-injection
  const rows = await User.find({ active: true });
  res.json(rows);
}

async function okObjectId(req, res) {
  // ok: fx-js-002-nosql-injection
  const doc = await db.collection("items").findOne({ _id: new ObjectId(req.params.id) });
  res.json(doc);
}

async function okUpdateValue(req, res) {
  // ok: fx-js-002-nosql-injection
  await User.updateOne({ _id: res.locals.userId }, { $set: { bio: req.body.bio } });
  res.sendStatus(204);
}

// --- Koa input style (FX-111) ---
router.post("/koa-login", async (ctx) => {
  // ruleid: fx-js-002-nosql-injection
  ctx.body = await User.findOne({ username: ctx.request.body.username, password: ctx.request.body.password });
});
