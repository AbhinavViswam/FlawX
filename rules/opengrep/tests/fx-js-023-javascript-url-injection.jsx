import { useSearchParams } from "react-router-dom";
import { useRouter } from "next/router";

function a() {
  const next = new URLSearchParams(location.search).get("next");
  const link = document.getElementById("back");
  // ruleid: fx-js-023-javascript-url-injection
  link.href = next;
}

function b() {
  const target = window.location.hash.slice(1);
  // ruleid: fx-js-023-javascript-url-injection
  document.querySelector("iframe").src = target;
}

function c(el) {
  const url = new URL(window.location.href).searchParams.get("redirect");
  // ruleid: fx-js-023-javascript-url-injection
  el.setAttribute("href", url);
}

function ReturnLink() {
  const [params] = useSearchParams();
  const returnTo = params.get("returnTo");
  // ruleid: fx-js-023-javascript-url-injection
  return <a href={returnTo}>Back</a>;
}

function Profile() {
  const router = useRouter();
  // ruleid: fx-js-023-javascript-url-injection
  return <a href={router.query.website}>Website</a>;
}

function Page({ searchParams }) {
  // ruleid: fx-js-023-javascript-url-injection
  return <a href={searchParams.next}>Continue</a>;
}

// --- safe cases ---

function ok1() {
  const id = new URLSearchParams(location.search).get("id");
  // ok: fx-js-023-javascript-url-injection
  document.getElementById("item").href = "/items/" + encodeURIComponent(id);
}

function ok2() {
  const q = new URLSearchParams(location.search).get("q");
  // ok: fx-js-023-javascript-url-injection
  document.getElementById("s").href = "/search?q=" + q;
}

function SearchLink() {
  const [params] = useSearchParams();
  const q = params.get("q");
  // ok: fx-js-023-javascript-url-injection
  return <a href={`/search?q=${q}`}>Search again</a>;
}

function ok3(el, user) {
  // ok: fx-js-023-javascript-url-injection
  el.href = user.homepage;
}

function ok4() {
  const next = new URLSearchParams(location.search).get("next");
  if (next.startsWith("/") && !next.startsWith("//")) {
    // ok: fx-js-023-javascript-url-injection
    document.getElementById("back").href = next;
  }
}

function ok5(el) {
  // ok: fx-js-023-javascript-url-injection
  el.textContent = new URLSearchParams(location.search).get("name");
}
