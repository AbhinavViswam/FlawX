// All secrets in this file are fake test values.
const jwt = require("jsonwebtoken");
const session = require("express-session");
const cookieParser = require("cookie-parser");
const cookieSession = require("cookie-session");
const app = require("express")();

function login(user) {
  // ruleid: fx-js-032-hardcoded-secret
  return jwt.sign({ id: user.id }, "flawx-demo-fake-jwt-secret", { expiresIn: "1h" });
}

function check(token) {
  // ruleid: fx-js-032-hardcoded-secret
  return jwt.verify(token, "flawx-demo-fake-jwt-secret");
}

// ruleid: fx-js-032-hardcoded-secret
app.use(session({ secret: "flawx-demo-fake-session-secret", resave: false }));

// ruleid: fx-js-032-hardcoded-secret
app.use(cookieParser("flawx-demo-fake-cookie-secret"));

// ruleid: fx-js-032-hardcoded-secret
app.use(cookieSession({ name: "s", keys: ["flawx-demo-fake-key"] }));

function loginOk(user) {
  // ok: fx-js-032-hardcoded-secret
  return jwt.sign({ id: user.id }, process.env.JWT_SECRET, { expiresIn: "1h" });
}

// ok: fx-js-032-hardcoded-secret
app.use(session({ secret: process.env.SESSION_SECRET, resave: false }));

// ok: fx-js-032-hardcoded-secret
app.use(cookieParser(process.env.COOKIE_SECRET));
