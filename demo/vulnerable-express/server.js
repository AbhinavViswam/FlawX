// DELIBERATELY VULNERABLE demo app for FlawX. Never deploy it. It listens on 127.0.0.1 only.
const path = require("path");
const express = require("express");
const cors = require("cors");
const cookieParser = require("cookie-parser");
const session = require("express-session");

const auth = require("./src/auth");
const users = require("./src/routes/users");
const tools = require("./src/routes/tools");

const app = express();
// No helmet and x-powered-by left on: missing security headers + version disclosure (FX-WEB-001/003/004/012).

// FX-JS-040 / FX-WEB-008: any origin may send credentialed requests.
app.use(cors({ origin: true, credentials: true }));

app.use(express.json());
// FX-JS-032: hardcoded cookie and session secrets.
app.use(cookieParser("flawx-demo-fake-cookie-secret"));
app.use(session({ secret: "flawx-demo-fake-session-secret", resave: false, saveUninitialized: true }));

app.post("/login", auth.login);
app.get("/me", auth.requireUser, (req, res) => res.json(req.user));
app.use("/users", users);
app.use("/tools", tools);

// FX-WEB-009 / FX-WEB-010: the project root (with .env, package.json, source maps) is served as static files.
app.use(express.static(path.join(__dirname, "public")));
app.use(express.static(__dirname, { dotfiles: "allow" }));

// The host is always 127.0.0.1; only the port can change (PORT, used by the FX-039 integration test).
const port = Number(process.env.PORT) || 3000;
app.listen(port, "127.0.0.1", () => {
  console.log(`flawx vulnerable demo on http://127.0.0.1:${port} (do not expose)`);
});
