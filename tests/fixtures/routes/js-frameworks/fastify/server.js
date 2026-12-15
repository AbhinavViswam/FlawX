const fastify = require("fastify")({ logger: true });
fastify.register(require("@fastify/helmet"));
fastify.get("/health", async () => ({ ok: true }));
fastify.get("/me", { preHandler: [fastify.authenticate] }, async (request) => request.user);
fastify.route({
  method: ["GET", "POST"],
  url: "/items",
  schema: { body: { type: "object", properties: { url: { type: "string" } } } },
  handler: async (request, reply) => ({}),
});
fastify.route({ method: "DELETE", url: "/items/:id", onRequest: async (request) => { await request.jwtVerify(); }, handler: async () => ({}) });
fastify.register(require("./routes/admin"), { prefix: "/admin" });
fastify.listen({ port: 3000 });
