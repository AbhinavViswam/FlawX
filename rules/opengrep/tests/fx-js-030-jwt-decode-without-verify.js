const jwt = require("jsonwebtoken");

function authenticate(req, res, next) {
  const token = req.headers.authorization.split(" ")[1];
  // ruleid: fx-js-030-jwt-decode-without-verify
  const user = jwt.decode(token);
  req.user = user;
  next();
}

const auth2 = (req, res, next) => {
  // ruleid: fx-js-030-jwt-decode-without-verify
  req.user = jwt.decode(req.cookies.token);
  next();
};

function authenticateOk(req, res, next) {
  const token = req.headers.authorization.split(" ")[1];
  const payload = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ["HS256"] });
  // ok: fx-js-030-jwt-decode-without-verify
  const header = jwt.decode(token, { complete: true });
  req.user = payload;
  next();
}

function verifyOnly(token) {
  // ok: fx-js-030-jwt-decode-without-verify
  return jwt.verify(token, process.env.JWT_SECRET);
}
