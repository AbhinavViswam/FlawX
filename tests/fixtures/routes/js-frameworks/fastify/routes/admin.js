module.exports = async function (fastify, opts) {
  fastify.addHook("onRequest", fastify.authenticate);
  fastify.get("/users", async () => []);
  fastify.post("/users/:id/ban", async () => ({}));
};
