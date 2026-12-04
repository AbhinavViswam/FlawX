const vm = require("vm");

function a(req) {
  // ruleid: fx-js-004-code-injection
  return eval(req.body.expr);
}

function b(req) {
  // ruleid: fx-js-004-code-injection
  return new Function("a", req.body.code);
}

function c(req) {
  // ruleid: fx-js-004-code-injection
  return vm.runInNewContext(req.body.code, {});
}

function d(req) {
  // ruleid: fx-js-004-code-injection
  setTimeout("run(" + req.query.x + ")", 100);
}

function ok1() {
  // ok: fx-js-004-code-injection
  return eval("1 + 1");
}

function ok2(req) {
  // ok: fx-js-004-code-injection
  setTimeout(() => run(req.query.x), 100);
}

function ok3(req) {
  // ok: fx-js-004-code-injection
  return JSON.parse(req.body.data);
}

function run() {}
