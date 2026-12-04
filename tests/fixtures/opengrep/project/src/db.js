const db = require("./pool");

function getUser(req) {
  return db.query("SELECT * FROM users WHERE id = " + req.params.id);
}

function getOrder(req) {
  return db.query(`SELECT * FROM orders WHERE id = ${req.query.id}`);
}

function safe(req) {
  return db.query("SELECT * FROM users WHERE id = $1", [req.params.id]);
}

module.exports = { getUser, getOrder, safe };
