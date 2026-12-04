const db = require("./db");
const knex = require("knex")({});

function a(req) {
  // ruleid: fx-js-001-sql-injection
  return db.query("SELECT * FROM users WHERE id = " + req.params.id);
}

function b(req) {
  // ruleid: fx-js-001-sql-injection
  return db.query(`SELECT * FROM users WHERE name = '${req.query.name}'`);
}

function c(req) {
  // ruleid: fx-js-001-sql-injection
  return knex.raw("SELECT * FROM t WHERE x = " + req.body.x);
}

async function d(prisma, req) {
  // ruleid: fx-js-001-sql-injection
  return prisma.$queryRawUnsafe(`SELECT * FROM users WHERE email = '${req.body.email}'`);
}

function e(req) {
  const sql = "SELECT * FROM orders WHERE id = " + req.params.id;
  // ruleid: fx-js-001-sql-injection
  return db.query(sql);
}

function f(sequelize, req) {
  // ruleid: fx-js-001-sql-injection
  return sequelize.query("DELETE FROM t WHERE id = " + req.params.id);
}

function ok1(req) {
  // ok: fx-js-001-sql-injection
  return db.query("SELECT * FROM users WHERE id = $1", [req.params.id]);
}

function ok2() {
  // ok: fx-js-001-sql-injection
  return db.query("SELECT COUNT(*) FROM users");
}

async function ok3(prisma, req) {
  // ok: fx-js-001-sql-injection
  return prisma.$queryRaw`SELECT * FROM users WHERE id = ${req.params.id}`;
}

function ok4(req) {
  // ok: fx-js-001-sql-injection
  return knex("users").where({ id: req.params.id });
}
