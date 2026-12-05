const logger = require("./logger");

function a(req) {
  // ruleid: fx-js-048-sensitive-data-logged
  console.log("login attempt", req.body.username, req.body.password);
}

function b(req) {
  // ruleid: fx-js-048-sensitive-data-logged
  logger.info(`auth header: ${req.headers.authorization}`);
}

function c(accessToken) {
  // ruleid: fx-js-048-sensitive-data-logged
  console.debug("token is " + accessToken);
}

function d(req) {
  // ruleid: fx-js-048-sensitive-data-logged
  console.error("bad request", { cookie: req.headers["cookie"] });
}

function e(config) {
  // ruleid: fx-js-048-sensitive-data-logged
  this.logger.warn("using key", config.apiKey);
}

function ok1(user) {
  // ok: fx-js-048-sensitive-data-logged
  console.log("password reset email sent to", user.email);
}

function ok2(token) {
  // ok: fx-js-048-sensitive-data-logged
  console.log("token length", token.length, "present:", !!token);
}

function ok3(req) {
  // ok: fx-js-048-sensitive-data-logged
  logger.info("request", req.method, req.url, req.id);
}

function ok4(tokenCount) {
  // ok: fx-js-048-sensitive-data-logged
  console.log("tokens used:", tokenCount);
}

function ok5(token) {
  // ok: fx-js-048-sensitive-data-logged
  console.log("has token:", token ? "yes" : "no");
}
