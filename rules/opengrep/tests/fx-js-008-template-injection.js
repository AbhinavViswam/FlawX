const ejs = require("ejs");
const pug = require("pug");
const Handlebars = require("handlebars");
const nunjucks = require("nunjucks");

app.post("/preview", (req, res) => {
  // ruleid: fx-js-008-template-injection
  res.send(ejs.render(req.body.template, { user: req.user }));
});

app.get("/greet", (req, res) => {
  const tpl = "<h1>Hello " + req.query.name + "</h1>";
  // ruleid: fx-js-008-template-injection
  const fn = pug.compile(tpl);
  res.send(fn({}));
});

app.post("/email", (req, res) => {
  // ruleid: fx-js-008-template-injection
  const fn = Handlebars.compile(req.body.body);
  res.send(fn({ name: "x" }));
});

app.get("/n", (req, res) => {
  // ruleid: fx-js-008-template-injection
  res.send(nunjucks.renderString(`Hi ${req.query.name}`, {}));
});

app.get("/ok-data", (req, res) => {
  // ok: fx-js-008-template-injection
  res.send(ejs.render("<h1>Hello <%= name %></h1>", { name: req.query.name }));
});

app.get("/ok-hbs-data", (req, res) => {
  const fn = Handlebars.compile("<p>{{name}}</p>");
  // ok: fx-js-008-template-injection
  res.send(fn({ name: req.query.name }));
});

app.get("/ok-nunjucks-data", (req, res) => {
  // ok: fx-js-008-template-injection
  res.send(nunjucks.renderString("Hi {{ name }}", { name: req.query.name }));
});

app.get("/ok-render-view", (req, res) => {
  // ok: fx-js-008-template-injection
  res.render("profile", { name: req.query.name });
});
