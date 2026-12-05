const crypto = require("crypto");

function a(text, password) {
  // ruleid: fx-js-047-weak-crypto
  const cipher = crypto.createCipher("aes-256-cbc", password);
  return cipher.update(text, "utf8", "hex") + cipher.final("hex");
}

function b(key, data) {
  // ruleid: fx-js-047-weak-crypto
  const cipher = crypto.createCipheriv("aes-128-ecb", key, null);
  return Buffer.concat([cipher.update(data), cipher.final()]);
}

function c(key, data) {
  // ruleid: fx-js-047-weak-crypto
  const cipher = crypto.createCipheriv("aes-256-cbc", key, Buffer.from("0123456789abcdef"));
  return Buffer.concat([cipher.update(data), cipher.final()]);
}

function d(key, data) {
  const iv = Buffer.alloc(16, 0);
  // ruleid: fx-js-047-weak-crypto
  const cipher = crypto.createCipheriv("aes-256-cbc", key, iv);
  return Buffer.concat([cipher.update(data), cipher.final()]);
}

function e(file) {
  // ruleid: fx-js-047-weak-crypto
  return crypto.createHash("md5").update(file).digest("hex");
}

function f(key, data) {
  // ruleid: fx-js-047-weak-crypto
  const cipher = crypto.createCipheriv("des", key, "12345678");
  return cipher.update(data);
}

function ok1(key, data) {
  const iv = crypto.randomBytes(12);
  // ok: fx-js-047-weak-crypto
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  return { iv, data: Buffer.concat([cipher.update(data), cipher.final()]), tag: cipher.getAuthTag() };
}

function ok2(file) {
  // ok: fx-js-047-weak-crypto
  return crypto.createHash("sha256").update(file).digest("hex");
}

function ok3(password) {
  // ok: fx-js-047-weak-crypto
  return crypto.createHash("md5").update(password).digest("hex");
}

function ok4(key, iv, data) {
  // ok: fx-js-047-weak-crypto
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  return decipher.update(data);
}
