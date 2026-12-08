/* inSight - shared logic for the 6-digit authenticator screens (verify.html, sms.html).
 * The server (api/index.php) checks the code, so nothing secret lives in the browser. */
function initTotpPage(cfg) {
  "use strict";
  var $ = function (id) { return document.getElementById(id); };
  var form = $(cfg.form), codeRow = $("codeRow"), hint = $(cfg.hint), verifyBtn = $("verifyBtn");
  var boxes = Array.prototype.slice.call(document.querySelectorAll(".code-box"));
  var DEFAULT_HINT = hint.textContent;
  var locked = false, lockTimer = null, usable = false;

  function setHint(text, type) { hint.textContent = text; hint.className = "hint" + (type ? " " + type : ""); }
  function setDisabled(off) { boxes.forEach(function (b) { b.disabled = off; }); verifyBtn.disabled = off; }
  function clearBoxes() { boxes.forEach(function (b) { b.value = ""; }); }
  function clearError() { codeRow.classList.remove("has-error"); if (!locked) setHint(DEFAULT_HINT); }

  // The server enforces the lockout; this only shows the countdown.
  function startLock(seconds) {
    setHint("Too many incorrect codes. Try again in " + seconds + "s.", "error-text");
    Api.lockBanner(seconds, codeRow, function () {
      locked = false;
      if (usable) { setDisabled(false); clearError(); boxes[0].focus(); }
    });
    locked = true;
    setDisabled(true);
    codeRow.classList.add("has-error");
    setHint("Too many incorrect codes.", "error-text");
  }

  boxes.forEach(function (box, i) {
    box.addEventListener("input", function () {
      box.value = box.value.replace(/\D/g, "");
      clearError();
      if (box.value && i < boxes.length - 1) boxes[i + 1].focus();
    });
    box.addEventListener("keydown", function (e) {
      if (e.key === "Backspace" && !box.value && i > 0) boxes[i - 1].focus();
      else if (e.key === "ArrowLeft" && i > 0) boxes[i - 1].focus();
      else if (e.key === "ArrowRight" && i < boxes.length - 1) boxes[i + 1].focus();
    });
    box.addEventListener("focus", function () { box.select(); });
    box.addEventListener("paste", function (e) {
      e.preventDefault();
      var text = (e.clipboardData || window.clipboardData).getData("text");
      var digits = text.replace(/\D/g, "").slice(0, boxes.length);
      digits.split("").forEach(function (d, idx) { boxes[idx].value = d; });
      boxes[Math.min(digits.length, boxes.length - 1)].focus();
      clearError();
    });
  });

  // ---- what does the server say about this session?
  setDisabled(true);
  var stateReady = Api.get("verify_state").then(function (st) {
    if (!st.ok || (cfg.requireFlow && st.flow !== cfg.requireFlow)) {
      window.location.replace(cfg.expiredTo);
      return null;
    }
    usable = true;
    setDisabled(false);
    if (cfg.onState) cfg.onState(st);
    if (!boxes[0].disabled) boxes[0].focus();
    return st;
  });

  // ---- verify
  form.addEventListener("submit", async function (e) {
    e.preventDefault();
    if (locked || !usable) return;

    var code = boxes.map(function (b) { return b.value; }).join("");
    if (code.length < boxes.length) {
      codeRow.classList.add("has-error");
      setHint("Please enter all 6 digits.", "error-text");
      return;
    }

    verifyBtn.disabled = true;
    var res = await Api.post("verify_totp", { code: code });
    verifyBtn.disabled = false;

    if (res.ok) {
      codeRow.classList.remove("has-error");
      setDisabled(true);
      usable = false;
      var toDashboard = res.next === "dashboard.html";
      setHint(toDashboard ? "Code verified! Redirecting to your dashboard..." : "Code verified! Taking you to set a new password...", "ok");
      setTimeout(function () { window.location.href = res.next; }, 800);
      return;
    }

    if (res.expired) { window.location.replace(cfg.expiredTo); return; }

    codeRow.classList.add("has-error");
    clearBoxes();

    if (res.noAuthenticator) {
      usable = false;
      setDisabled(true);
      setHint(res.error, "error-text");
      return;
    }
    if (res.status === 429 || res.locked) { startLock(res.locked || 60); return; }
    setHint(res.error || "Something went wrong. Please try again.", "error-text");
    boxes[0].focus();
  });

  return stateReady;
}
