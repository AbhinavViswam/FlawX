const fastify = require("fastify")();

fastify.get("/", async () => "home");

fastify.register(
  async function publicApi(instance, opts) {
    instance.get("/status", async () => ({ ok: true }));
  },
  { prefix: "/public" },
);

fastify.register(async (api) => {
  api.addHook("onRequest", api.authenticate);
  api.get("/me", async (request) => request.user);

  api.register(
    async (admin) => {
      admin.delete("/users/:id", async (request) => ({ id: request.params.id }));
    },
    { prefix: "/admin" },
  );
}, { prefix: "/v1" });

fastify.get("/after", async () => "still public");
