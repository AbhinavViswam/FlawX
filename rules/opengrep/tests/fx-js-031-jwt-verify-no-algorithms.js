const jwt = require("jsonwebtoken");

function a(req) {
  // ruleid: fx-js-031-jwt-verify-no-algorithms
  return jwt.verify(req.headers.authorization, process.env.JWT_SECRET);
}

function b(token, key) {
  // ruleid: fx-js-031-jwt-verify-no-algorithms
  return jwt.verify(token, key, { maxAge: "1h", issuer: "flawx" });
}

function c(token, key, done) {
  // ruleid: fx-js-031-jwt-verify-no-algorithms
  jwt.verify(token, key, (err, payload) => {
    done(err, payload);
  });
}

function d(token, key) {
  // ruleid: fx-js-031-jwt-verify-no-algorithms
  return jwt.verify(token, key, { algorithms: ["HS256", "none"] });
}

function e(token, key, cb) {
  // ruleid: fx-js-031-jwt-verify-no-algorithms
  jwt.verify(token, key, { audience: "api" }, function (err, payload) {
    cb(err, payload);
  });
}

function ok1(token, key) {
  // ok: fx-js-031-jwt-verify-no-algorithms
  return jwt.verify(token, key, { algorithms: ["HS256"] });
}

function ok2(token, publicKey, cb) {
  // ok: fx-js-031-jwt-verify-no-algorithms
  jwt.verify(token, publicKey, { algorithms: ["RS256"], audience: "api" }, cb);
}

function ok3(token, key, options) {
  // ok: fx-js-031-jwt-verify-no-algorithms
  return jwt.verify(token, key, options);
}

function ok4(signer, data) {
  // ok: fx-js-031-jwt-verify-no-algorithms
  return signer.verify(data, "sig");
}
