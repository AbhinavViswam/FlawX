function a(el, data) {
  // ruleid: fx-js-021-dom-xss-sink
  el.innerHTML = data.comment;
}

function b() {
  const name = new URLSearchParams(location.search).get("name");
  // ruleid: fx-js-021-dom-xss-sink
  document.getElementById("hi").innerHTML = "Hello " + name;
}

function c(el, html) {
  // ruleid: fx-js-021-dom-xss-sink
  el.insertAdjacentHTML("beforeend", html);
}

function d() {
  // ruleid: fx-js-021-dom-xss-sink
  document.write(location.hash.slice(1));
}

function e(el, html) {
  // ruleid: fx-js-021-dom-xss-sink
  el.outerHTML = html;
}

function ok1(el, data) {
  // ok: fx-js-021-dom-xss-sink
  el.textContent = data.comment;
}

function ok2(el) {
  // ok: fx-js-021-dom-xss-sink
  el.innerHTML = "<p>Loading...</p>";
}

function ok3(el, html) {
  // ok: fx-js-021-dom-xss-sink
  el.innerHTML = DOMPurify.sanitize(html);
}
