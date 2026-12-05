const crypto = require("crypto");

function a(req, expected) {
  // ruleid: fx-js-035-non-constant-time-compare
  if (req.headers["x-signature"] === expected) {
    return true;
  }
  return false;
}

function b(req, secret) {
  const digest = crypto.createHmac("sha256", secret).update(req.rawBody).digest("hex");
  // ruleid: fx-js-035-non-constant-time-compare
  return digest === req.get("X-Hub-Signature");
}

function c(provided, user) {
  // ruleid: fx-js-035-non-constant-time-compare
  if (provided != user.apiKey) {
    throw new Error("unauthorized");
  }
}

function d(req, session) {
  // ruleid: fx-js-035-non-constant-time-compare
  return req.body.csrfToken !== session.csrfToken;
}

function ok1(token) {
  // ok: fx-js-035-non-constant-time-compare
  if (token === undefined || token === null) return false;
  // ok: fx-js-035-non-constant-time-compare
  return typeof token === "string";
}

function ok2(a, b) {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  // ok: fx-js-035-non-constant-time-compare
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

function ok3(signature) {
  // ok: fx-js-035-non-constant-time-compare
  return signature.length === 64;
}

function ok4(resp, nextPageToken) {
  // ok: fx-js-035-non-constant-time-compare
  return resp.nextPageToken === nextPageToken;
}

function ok5(route) {
  // ok: fx-js-035-non-constant-time-compare
  return window.location.hash === route;
}

function ok6(a, b) {
  // ok: fx-js-035-non-constant-time-compare
  return a.name === b.name;
}
