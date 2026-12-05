const express = require("express");
const session = require("express-session");

const app = express();
const router = express.Router();
app.use(express.urlencoded({ extended: false }));
app.use(session({ secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false }));

// ruleid: fx-js-049-missing-csrf-protection
app.post("/transfer", (req, res) => {
  transferMoney(req.session.userId, req.body.to, req.body.amount);
  res.redirect("/");
});

// ruleid: fx-js-049-missing-csrf-protection
router.delete("/account", async function (req, res) {
  await deleteAccount(req.session.userId);
  res.sendStatus(204);
});

// ok: fx-js-049-missing-csrf-protection
app.get("/profile", (req, res) => {
  res.render("profile", { user: req.session.user });
});

// ok: fx-js-049-missing-csrf-protection
const r = axios.post("https://api.example.com/hook", { a: 1 });

function transferMoney() {}
function deleteAccount() {}
