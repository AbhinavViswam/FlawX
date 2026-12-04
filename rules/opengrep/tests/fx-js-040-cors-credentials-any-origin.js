const cors = require("cors");
const app = require("express")();

// ruleid: fx-js-040-cors-credentials-any-origin
app.use(cors({ origin: "*", credentials: true }));

// ruleid: fx-js-040-cors-credentials-any-origin
app.use(cors({ credentials: true, origin: true }));

app.use(function (req, res, next) {
  // ruleid: fx-js-040-cors-credentials-any-origin
  res.setHeader("Access-Control-Allow-Origin", req.headers.origin);
  res.setHeader("Access-Control-Allow-Credentials", "true");
  next();
});

// ok: fx-js-040-cors-credentials-any-origin
app.use(cors({ origin: ["https://app.example.com"], credentials: true }));

// ok: fx-js-040-cors-credentials-any-origin
app.use(cors({ origin: "*" }));

app.use(function (req, res, next) {
  // ok: fx-js-040-cors-credentials-any-origin
  res.setHeader("Access-Control-Allow-Origin", req.headers.origin);
  next();
});
