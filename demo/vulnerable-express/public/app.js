// FX-JS-021: DOM XSS. Try /#<img src=x onerror=alert(1)>
function greet() {
  const name = decodeURIComponent(location.hash.slice(1)) || "visitor";
  document.getElementById("greeting").innerHTML = "Hello " + name;
}
greet();
//# sourceMappingURL=app.js.map
