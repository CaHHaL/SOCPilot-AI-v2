/* Setup guide: renders commands from the server URL / token the user enters. */
(function () {
  "use strict";

  var KEY = "socpilot.setup";
  var serverIn = document.getElementById("in-server");
  var tokenIn = document.getElementById("in-token");

  function load() {
    try { return JSON.parse(localStorage.getItem(KEY)) || {}; } catch (e) { return {}; }
  }
  function save(v) {
    try { localStorage.setItem(KEY, JSON.stringify(v)); } catch (e) { /* private mode */ }
  }

  // Default guess: behind a load balancer/ingress (no explicit port) the webhook shares this origin;
  // with Docker Compose the webhook server is on :8000 of the same host.
  function defaultServer() {
    var l = window.location;
    if (!l.port || l.port === "80" || l.port === "443") return l.origin;
    return l.protocol + "//" + l.hostname + ":8000";
  }

  var saved = load();
  serverIn.value = saved.server || defaultServer();
  tokenIn.value = saved.token || "";

  // Keep the original (template) text of every command block.
  var blocks = Array.prototype.slice.call(document.querySelectorAll("pre[data-tpl]"));
  blocks.forEach(function (b) { b.dataset.src = b.innerHTML; });

  function esc(s) {
    return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  }

  function render() {
    var server = serverIn.value.trim().replace(/\/+$/, "") || "http://SOCPILOT_HOST:8000";
    var token = tokenIn.value.trim() || "YOUR_TOKEN";
    // The agent download is served by the dashboard (port 8080 in compose), not the webhook port.
    var dash = window.location.origin;
    save({ server: serverIn.value.trim(), token: tokenIn.value.trim() });
    blocks.forEach(function (b) {
      b.innerHTML = b.dataset.src
        .split("{{SERVER_DASH}}").join(esc(dash))
        .split("{{SERVER}}").join(esc(server))
        .split("{{TOKEN}}").join(esc(token));
    });
  }
  serverIn.addEventListener("input", render);
  tokenIn.addEventListener("input", render);
  render();

  // Tabs
  var tabs = document.querySelectorAll(".tabs button");
  tabs.forEach(function (t) {
    t.addEventListener("click", function () {
      tabs.forEach(function (x) { x.classList.toggle("on", x === t); });
      document.querySelectorAll(".pane").forEach(function (p) {
        p.classList.toggle("on", p.id === "pane-" + t.dataset.tab);
      });
    });
  });

  // Copy buttons
  document.querySelectorAll("button[data-copy]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var text = btn.parentElement.querySelector("pre").innerText;
      var done = function () {
        btn.textContent = "copied ✓";
        setTimeout(function () { btn.textContent = "copy"; }, 1400);
      };
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(text).then(done, done);
      } else {
        var ta = document.createElement("textarea");
        ta.value = text; document.body.appendChild(ta); ta.select();
        try { document.execCommand("copy"); } catch (e) { /* ignore */ }
        document.body.removeChild(ta); done();
      }
    });
  });
})();
