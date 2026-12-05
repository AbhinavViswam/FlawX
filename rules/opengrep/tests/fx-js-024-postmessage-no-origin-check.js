// ruleid: fx-js-024-postmessage-no-origin-check
window.addEventListener("message", function (event) {
  document.getElementById("out").innerHTML = event.data.html;
});

// ruleid: fx-js-024-postmessage-no-origin-check
window.addEventListener("message", (e) => {
  if (e.data.type === "login") {
    localStorage.setItem("token", e.data.token);
  }
});

// ruleid: fx-js-024-postmessage-no-origin-check
window.onmessage = function (msg) {
  eval(msg.data);
};

function setup() {
  const handler = (event) => {
    store.dispatch(event.data);
  };
  // ruleid: fx-js-024-postmessage-no-origin-check
  window.addEventListener("message", handler);
  return () => window.removeEventListener("message", handler);
}

// ruleid: fx-js-024-postmessage-no-origin-check
window.addEventListener("message", onWidgetMessage, false);

function onWidgetMessage(evt) {
  location.href = evt.data.redirect;
}

// --- safe cases ---

// ok: fx-js-024-postmessage-no-origin-check
window.addEventListener("message", function (event) {
  if (event.origin !== "https://app.example.com") return;
  render(event.data);
});

// ok: fx-js-024-postmessage-no-origin-check
window.addEventListener("message", (e) => {
  if (e.data && e.data.kind === "resize") {
    if (TRUSTED_ORIGINS.includes(e.origin)) {
      resize(e.data.height);
    }
  }
});

// ok: fx-js-024-postmessage-no-origin-check
window.addEventListener("message", ({ origin, data }) => {
  if (origin !== "https://app.example.com") return;
  render(data);
});

function setup2() {
  const handler = (event) => {
    if (event.origin !== window.location.origin) return;
    store.dispatch(event.data);
  };
  // ok: fx-js-024-postmessage-no-origin-check
  window.addEventListener("message", handler);
}

// ok: fx-js-024-postmessage-no-origin-check
window.addEventListener("message", onTrustedMessage);

function onTrustedMessage(evt) {
  if (evt.origin !== "https://pay.example.com") {
    return;
  }
  complete(evt.data);
}

const worker = new Worker("worker.js");
// ok: fx-js-024-postmessage-no-origin-check
worker.addEventListener("message", (e) => console.log(e.data));

// ok: fx-js-024-postmessage-no-origin-check
window.addEventListener("resize", (e) => layout(e));
