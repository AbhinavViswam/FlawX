function a(res, token) {
  // ruleid: fx-js-036-insecure-cookie
  res.cookie("session", token);
}

function b(res, token) {
  // ruleid: fx-js-036-insecure-cookie
  res.cookie("session", token, { maxAge: 3600000 });
}

function c(res, token) {
  // ruleid: fx-js-036-insecure-cookie
  res.cookie("session", token, { httpOnly: true });
}

function d(res, token) {
  // ruleid: fx-js-036-insecure-cookie
  res.cookie("session", token, { secure: true, sameSite: "lax" });
}

function ok1(res, token) {
  // ok: fx-js-036-insecure-cookie
  res.cookie("session", token, { httpOnly: true, secure: true, sameSite: "lax" });
}

function ok2(res, token) {
  // ok: fx-js-036-insecure-cookie
  res.cookie("session", token, { sameSite: "strict", secure: true, httpOnly: true });
}

function ok3(res, token, options) {
  // ok: fx-js-036-insecure-cookie
  res.cookie("session", token, options);
}
