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

// --- Fastify, NestJS and Koa (FX-110) ---
// ruleid: fx-js-040-cors-credentials-any-origin
fastify.register(require("@fastify/cors"), { origin: true, credentials: true });

// ok: fx-js-040-cors-credentials-any-origin
fastify.register(require("@fastify/cors"), { origin: ["https://app.example.com"], credentials: true });

async function bootstrap() {
  const nest = await NestFactory.create(AppModule);
  // ruleid: fx-js-040-cors-credentials-any-origin
  nest.enableCors({ origin: "*", credentials: true });
  // ok: fx-js-040-cors-credentials-any-origin
  nest.enableCors({ origin: ["https://app.example.com"], credentials: true });
}

// ruleid: fx-js-040-cors-credentials-any-origin
const nest2 = NestFactory.create(AppModule, { cors: { credentials: true, origin: true } });

const kcors = require("@koa/cors");
// ruleid: fx-js-040-cors-credentials-any-origin
koa.use(kcors({ credentials: true }));
// ruleid: fx-js-040-cors-credentials-any-origin
koa.use(kcors({ origin: (ctx) => ctx.get("Origin"), credentials: true }));
// ok: fx-js-040-cors-credentials-any-origin
koa.use(kcors({ origin: "https://app.example.com", credentials: true }));
