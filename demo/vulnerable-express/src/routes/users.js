const express = require("express");
const db = require("../db");

const router = express.Router();

router.get("/:id", async (req, res) => {
  // FX-JS-001: SQL injection via string concatenation.
  const result = await db.query("SELECT * FROM users WHERE id = " + req.params.id);
  res.json(result);
});

router.get("/", async (req, res) => {
  // FX-JS-001: SQL injection via template literal.
  const result = await db.query(`SELECT * FROM users WHERE name LIKE '%${req.query.q}%'`);
  res.json(result);
});

module.exports = router;
