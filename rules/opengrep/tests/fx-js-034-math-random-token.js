const crypto = require("crypto");

function a() {
  // ruleid: fx-js-034-math-random-token
  const resetToken = Math.random().toString(36).slice(2);
  return resetToken;
}

function b(user) {
  // ruleid: fx-js-034-math-random-token
  user.otp = Math.floor(100000 + Math.random() * 900000);
}

function c(userId) {
  // ruleid: fx-js-034-math-random-token
  return { userId, sessionId: Math.random().toString(16).substring(2) };
}

// ruleid: fx-js-034-math-random-token
const apiKey = "key_" + Math.random().toString(36);

function generateToken() {
  // ruleid: fx-js-034-math-random-token
  return Math.random().toString(36).substring(2, 15);
}

// ruleid: fx-js-034-math-random-token
const makeNonce = () => Math.random().toString(36);

function ok1() {
  // ok: fx-js-034-math-random-token
  const resetToken = crypto.randomBytes(32).toString("hex");
  return resetToken;
}

function ok2(items) {
  // ok: fx-js-034-math-random-token
  const index = Math.floor(Math.random() * items.length);
  return items[index];
}

function ok3(attempt) {
  // ok: fx-js-034-math-random-token
  const delay = 2 ** attempt * 100 + Math.random() * 100;
  return delay;
}

function ok4() {
  // ok: fx-js-034-math-random-token
  const elementId = "el-" + Math.random().toString(36).slice(2);
  return elementId;
}

function shuffle(arr) {
  // ok: fx-js-034-math-random-token
  return arr.sort(() => Math.random() - 0.5);
}

function ok5() {
  // ok: fx-js-034-math-random-token
  const valid = Math.random() > 0.5;
  return valid;
}
