const jwt = require("jsonwebtoken");

// FX-JS-032: hardcoded JWT secret (fake value).
const JWT_SECRET = "flawx-demo-fake-jwt-secret";

function login(req, res) {
  const user = { id: 1, name: req.body.name || "demo" };
  // FX-JS-032: secret literal passed directly.
  const token = jwt.sign(user, "flawx-demo-fake-jwt-secret", { expiresIn: "1h" });
  // FX-JS-036 / FX-WEB-005: session cookie without httpOnly / secure / sameSite.
  res.cookie("token", token);
  res.json({ token, secretLength: JWT_SECRET.length });
}

function requireUser(req, res, next) {
  const token = req.cookies.token || (req.headers.authorization || "").replace("Bearer ", "");
  // FX-JS-030: the token is decoded but its signature is never verified.
  const user = jwt.decode(token);
  if (!user) {
    return res.status(401).json({ error: "login required" });
  }
  req.user = user;
  next();
}

module.exports = { login, requireUser };
