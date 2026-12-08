/* inSight - adds a show / hide (eye) button to every password box that does not have one yet. */
(function () {
  "use strict";

  var EYE = '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="#6b7280" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>';
  var EYE_OFF = '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="#6b1f3d" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/><path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/><path d="M14.12 14.12a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/></svg>';

  var css = document.createElement("style");
  css.textContent =
    ".pw-wrap{position:relative;display:block}" +
    ".pw-wrap input{padding-right:44px !important}" +
    ".pw-eye{position:absolute;top:0;bottom:0;right:0;width:42px;background:none;border:0;padding:0;cursor:pointer;display:flex;align-items:center;justify-content:center}" +
    ".pw-eye:focus-visible{outline:2px solid #6b1f3d;border-radius:8px}";
  document.head.appendChild(css);

  document.querySelectorAll('input[type="password"]').forEach(function (input) {
    if (input.closest(".password-wrap, .pw-wrap")) return;           // already has its own button

    var wrap = document.createElement("div");
    wrap.className = "pw-wrap";
    // keep the spacing under the box where it was, so the eye stays centred on the box itself
    var mb = getComputedStyle(input).marginBottom;
    input.parentNode.insertBefore(wrap, input);
    wrap.appendChild(input);
    wrap.style.marginBottom = mb;
    input.style.marginBottom = "0";

    var btn = document.createElement("button");
    btn.type = "button";
    btn.className = "pw-eye";
    btn.setAttribute("aria-label", "Show password");
    btn.innerHTML = EYE;
    btn.addEventListener("click", function () {
      var show = input.type === "password";
      input.type = show ? "text" : "password";
      btn.innerHTML = show ? EYE_OFF : EYE;
      btn.setAttribute("aria-label", show ? "Hide password" : "Show password");
    });
    wrap.appendChild(btn);
  });
})();
