const cp = require("child_process");
const { exec, execSync } = require("child_process");

function a(req) {
  // ruleid: fx-js-003-command-injection
  cp.exec("ping -c 1 " + req.query.host);
}

function b(req) {
  // ruleid: fx-js-003-command-injection
  exec(`git log ${req.query.ref}`, () => {});
}

function c(req) {
  // ruleid: fx-js-003-command-injection
  execSync("convert " + req.body.file);
}

function d(req) {
  // ruleid: fx-js-003-command-injection
  cp.spawn(req.query.cmd, [], { shell: true });
}

function e(cmd) {
  // ruleid: fx-js-003-command-injection
  require("child_process").execSync(cmd);
}

function ok1() {
  // ok: fx-js-003-command-injection
  cp.exec("ls -la");
}

function ok2(req) {
  // ok: fx-js-003-command-injection
  cp.execFile("ping", ["-c", "1", req.query.host]);
}

function ok3(req) {
  // ok: fx-js-003-command-injection
  cp.spawn("git", ["log", req.query.ref]);
}

function ok4(str) {
  // ok: fx-js-003-command-injection
  return /a+/.exec(str);
}
