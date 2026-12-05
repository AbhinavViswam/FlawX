const express = require("express");
const helmet = require("helmet");

function plainApp() {
  // ruleid: fx-js-042-x-powered-by-enabled
  const app = express();
  app.use(express.json());
  app.listen(3000);
}

function otherSetting() {
  // ruleid: fx-js-042-x-powered-by-enabled
  const app = require("express")();
  app.set("trust proxy", 1);
  app.listen(3001);
}

function disabled() {
  // ok: fx-js-042-x-powered-by-enabled
  const app = express();
  app.disable("x-powered-by");
  app.listen(3002);
}

function setFalse() {
  // ok: fx-js-042-x-powered-by-enabled
  const app = express();
  app.set("x-powered-by", false);
  app.listen(3003);
}

function withHelmet() {
  // ok: fx-js-042-x-powered-by-enabled
  const app = express();
  app.use(helmet());
  app.listen(3004);
}

function routerOnly() {
  // ok: fx-js-042-x-powered-by-enabled
  const router = express.Router();
  return router;
}
