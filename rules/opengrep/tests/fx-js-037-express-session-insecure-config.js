const express = require("express");
const session = require("express-session");

const app = express();

app.use(
  // ruleid: fx-js-037-express-session-insecure-config
  session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
  }),
);

app.use(
  // ruleid: fx-js-037-express-session-insecure-config
  session({
    secret: process.env.SESSION_SECRET,
    cookie: { maxAge: 60000, httpOnly: true },
  }),
);

app.use(
  // ruleid: fx-js-037-express-session-insecure-config
  session({
    secret: process.env.SESSION_SECRET,
    cookie: { secure: false },
  }),
);

app.use(
  // ruleid: fx-js-037-express-session-insecure-config
  session({
    secret: process.env.SESSION_SECRET,
    cookie: { secure: true, httpOnly: false },
  }),
);

app.use(
  // ruleid: fx-js-037-express-session-insecure-config
  session({
    secret: "keyboard cat",
    cookie: { secure: true, httpOnly: true },
  }),
);

app.use(
  // ok: fx-js-037-express-session-insecure-config
  session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: { secure: true, httpOnly: true, sameSite: "lax" },
  }),
);

app.use(
  // ok: fx-js-037-express-session-insecure-config
  session({
    secret: process.env.SESSION_SECRET,
    cookie: { secure: process.env.NODE_ENV === "production", sameSite: "strict" },
  }),
);

const cookieOptions = { secure: true, httpOnly: true };
app.use(
  // ok: fx-js-037-express-session-insecure-config
  session({ secret: process.env.SESSION_SECRET, cookie: cookieOptions }),
);
