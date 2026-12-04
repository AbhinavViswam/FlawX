const cp = require("child_process");

function ping(req) {
  cp.exec("ping -c 1 " + req.query.host);
}

function calc(req) {
  return eval(req.body.expr);
}

module.exports = { ping, calc };
