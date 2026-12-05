import { redirect } from "next/navigation";

const ALLOWED = ["/home", "/dashboard"];

app.get("/login", (req, res) => {
  // ruleid: fx-js-007-open-redirect
  res.redirect(req.query.next);
});

app.post("/logout", (req, res) => {
  // ruleid: fx-js-007-open-redirect
  res.redirect(302, req.body.returnTo);
});

app.get("/go", (req, res) => {
  const target = "" + req.query.url;
  // ruleid: fx-js-007-open-redirect
  res.redirect(target);
});

app.get("/proto", (req, res) => {
  // ruleid: fx-js-007-open-redirect
  res.redirect("https://" + req.query.host + "/welcome");
});

export default function Page({ searchParams }) {
  // ruleid: fx-js-007-open-redirect
  redirect(searchParams.callbackUrl);
}

export async function GET(request) {
  const url = new URL(request.url);
  // ruleid: fx-js-007-open-redirect
  redirect(url.searchParams.get("next"));
}

app.get("/ok-path", (req, res) => {
  // ok: fx-js-007-open-redirect
  res.redirect("/users/" + req.params.id);
});

app.get("/ok-template", (req, res) => {
  // ok: fx-js-007-open-redirect
  res.redirect(`/orders/${req.params.id}`);
});

app.get("/ok-allowlist", (req, res) => {
  const next = req.query.next;
  if (!ALLOWED.includes(next)) {
    return res.redirect("/");
  }
  // ok: fx-js-007-open-redirect
  res.redirect(next);
});

app.get("/ok-constant", (req, res) => {
  // ok: fx-js-007-open-redirect
  res.redirect("/login");
});
