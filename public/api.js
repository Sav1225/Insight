/* inSight - tiny helper for talking to the PHP backend (api/index.php). */
(function (global) {
  "use strict";

  var URL = "api/index.php?action=";

  async function call(action, data) {
    if (location.protocol === "file:") {
      return { ok: false, error: "Open this page through the web server (http://localhost/ or your site address), not by double-clicking the file." };
    }
    var opts = { credentials: "same-origin" };
    if (data !== undefined) {
      opts.method = "POST";
      opts.headers = { "Content-Type": "application/json" };
      opts.body = JSON.stringify(data);
    }
    try {
      var res = await fetch(URL + action, opts);
      var json = await res.json();
      json.status = res.status;
      return json;
    } catch (err) {
      return { ok: false, status: 0, error: "Cannot reach the server. Check your connection and try again in a moment." };
    }
  }

  // Big visible countdown (60, 59, 58 ...) shown right after `anchor` while the server has the form locked.
  // Calls done() when it reaches 0. Returns a function that removes the banner early.
  function lockBanner(seconds, anchor, done) {
    if (!document.getElementById("lock-banner-css")) {
      var st = document.createElement("style");
      st.id = "lock-banner-css";
      st.textContent = ".lock-banner{margin:10px 0 0;color:#b91c1c;font-size:13px;line-height:1.4;text-align:center;font-family:inherit}";
      document.head.appendChild(st);
    }
    var old = document.querySelector(".lock-banner");
    if (old) old.remove();
    var box = document.createElement("div");
    box.className = "lock-banner";
    box.setAttribute("role", "status");
    box.innerHTML = 'Too many incorrect attempts. Try again in <span class="lock-num"></span>s.';
    anchor.insertAdjacentElement("afterend", box);
    var num = box.querySelector(".lock-num");
    var until = Date.now() + seconds * 1000, timer = null;
    function stop() { clearInterval(timer); box.remove(); }
    function tick() {
      var left = Math.ceil((until - Date.now()) / 1000);
      if (left > 0) {
        num.textContent = left;
      } else { stop(); if (done) done(); }
    }
    tick();
    timer = setInterval(tick, 250);
    return stop;
  }

  global.Api = {
    lockBanner: lockBanner,
    get: function (action) { return call(action); },
    post: function (action, data) { return call(action, data || {}); }
  };
})(window);
