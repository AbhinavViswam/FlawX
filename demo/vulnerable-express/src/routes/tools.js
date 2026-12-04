const express = require("express");
const cp = require("child_process");

const router = express.Router();

router.get("/ping", (req, res) => {
  // FX-JS-003: command injection (try ?host=127.0.0.1;whoami).
  cp.exec("ping -c 1 " + req.query.host, (err, stdout) => res.type("text").send(stdout || String(err)));
});

router.post("/calc", (req, res) => {
  // FX-JS-004: code injection through eval.
  res.json({ result: eval(req.body.expr) });
});

module.exports = router;
