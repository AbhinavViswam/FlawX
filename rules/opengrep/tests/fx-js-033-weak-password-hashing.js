const crypto = require("crypto");
const bcrypt = require("bcrypt");

function a(req) {
  // ruleid: fx-js-033-weak-password-hashing
  return crypto.createHash("md5").update(req.body.password).digest("hex");
}

function b(password, salt) {
  // ruleid: fx-js-033-weak-password-hashing
  return crypto.createHash("sha256").update(password + salt).digest("hex");
}

function c(user) {
  const h = crypto.createHash("sha1");
  // ruleid: fx-js-033-weak-password-hashing
  h.update(user.newPassword);
  return h.digest("hex");
}

async function d(plainPwd) {
  // ruleid: fx-js-033-weak-password-hashing
  return bcrypt.hash(plainPwd, 8);
}

function e(password) {
  // ruleid: fx-js-033-weak-password-hashing
  const salt = bcrypt.genSaltSync(4);
  return bcrypt.hashSync(password, salt);
}

function ok1(body) {
  // ok: fx-js-033-weak-password-hashing
  return crypto.createHash("sha256").update(body).digest("hex");
}

function ok2(resetToken) {
  // ok: fx-js-033-weak-password-hashing
  return crypto.createHash("sha256").update(resetToken).digest("hex");
}

async function ok3(password) {
  // ok: fx-js-033-weak-password-hashing
  return bcrypt.hash(password, 12);
}

async function ok4(password, rounds) {
  // ok: fx-js-033-weak-password-hashing
  return bcrypt.hash(password, rounds);
}

function ok5(password, salt, cb) {
  // ok: fx-js-033-weak-password-hashing
  crypto.scrypt(password, salt, 64, cb);
}

function ok6(passwordResetToken) {
  // ok: fx-js-033-weak-password-hashing
  return crypto.createHash("sha256").update(passwordResetToken).digest("hex");
}
