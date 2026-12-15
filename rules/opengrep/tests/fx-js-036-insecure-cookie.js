function a(res, token) {
  // ruleid: fx-js-036-insecure-cookie
  res.cookie("session", token);
}

function b(res, token) {
  // ruleid: fx-js-036-insecure-cookie
  res.cookie("session", token, { maxAge: 3600000 });
}

function c(res, token) {
  // ruleid: fx-js-036-insecure-cookie
  res.cookie("session", token, { httpOnly: true });
}

function d(res, token) {
  // ruleid: fx-js-036-insecure-cookie
  res.cookie("session", token, { secure: true, sameSite: "lax" });
}

function ok1(res, token) {
  // ok: fx-js-036-insecure-cookie
  res.cookie("session", token, { httpOnly: true, secure: true, sameSite: "lax" });
}

function ok2(res, token) {
  // ok: fx-js-036-insecure-cookie
  res.cookie("session", token, { sameSite: "strict", secure: true, httpOnly: true });
}

function ok3(res, token, options) {
  // ok: fx-js-036-insecure-cookie
  res.cookie("session", token, options);
}

// --- Fastify and Koa (FX-110) ---
fastify.get("/fastify-login", async (request, reply) => {
  // ruleid: fx-js-036-insecure-cookie
  reply.setCookie("sid", token);
  // ruleid: fx-js-036-insecure-cookie
  reply.setCookie("sid", token, { path: "/", secure: true });
  // ok: fx-js-036-insecure-cookie
  reply.setCookie("sid", token, { path: "/", httpOnly: true, secure: true, sameSite: "lax" });
});

router.post("/koa-login", async (ctx) => {
  // ruleid: fx-js-036-insecure-cookie
  ctx.cookies.set("sid", token, { httpOnly: false });
  // ok: fx-js-036-insecure-cookie
  ctx.cookies.set("sid", token, { secure: true, sameSite: "lax" });
});
