/* inSight - Settings page of the dashboard. Renders into #view-settings and talks to api/settings.php through Api. */
(function (global) {
  "use strict";

  var $ = function (id) { return document.getElementById(id); };
  var esc = function (s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  };
  var D = null;        // last settings_get answer
  var codes = null;    // backup codes just generated (shown once, until the page is left)

  var ACTIONS = { profile: "settings_profile", password: "settings_password", email: "settings_email",
                  phone: "settings_phone", question: "settings_question", codes: "settings_codes" };
  var DONE = { profile: "Profile updated", password: "Password changed", email: "Email updated",
               phone: "Phone number updated", question: "Security question updated", codes: "New backup codes generated" };

  var st = document.createElement("style");
  st.textContent =
    ".st{max-width:584px;margin:0 auto;padding:0 22px 48px}" +
    ".st-card{margin-bottom:16px;overflow:hidden;background:var(--card);border:1px solid var(--line);border-radius:14px}" +
    ".st-card>h3{padding:11px 16px;font-size:10.5px;font-weight:700;letter-spacing:.07em;text-transform:uppercase;color:var(--muted);border-bottom:1px solid var(--line)}" +
    ".st-row{padding:12px 16px;border-bottom:1px solid var(--line)}.st-row:last-child{border-bottom:0}" +
    ".st-top{display:flex;align-items:center;gap:12px}.st-top .t{flex:1;min-width:0}" +
    ".st-top b{display:block;font-size:13px}.st-top small{font-size:11.5px;color:var(--muted);overflow-wrap:anywhere}" +
    ".st-btn{padding:6px 12px;font-size:12px;font-weight:600;border:1px solid var(--line);border-radius:8px;background:var(--card)}" +
    ".st-btn:hover{background:var(--soft)}.st-btn.pri{color:#fff;background:var(--maroon);border-color:var(--maroon)}.st-btn:disabled{opacity:.55;cursor:not-allowed}" +
    ".st-form{display:grid;gap:10px;margin-top:12px}.st-form label{display:grid;gap:4px;font-size:11.5px;font-weight:600;color:var(--muted)}" +
    ".st-form input,.st-form select{width:100%;padding:9px 10px;font:inherit;font-size:13px;color:var(--text);background:var(--bg);border:1px solid var(--line);border-radius:8px}" +
    ".st-form input:focus,.st-form select:focus{outline:2px solid var(--maroon);outline-offset:-1px}" +
    ".st-note{font-size:11.5px;line-height:1.5;color:var(--muted)}" +
    ".st-err{min-height:0;font-size:11.5px;color:#e11d48}.st-err:empty{display:none}.st-err.ok{color:#15803d}" +
    ".st-codes{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0 10px}" +
    ".st-tile{width:54px;height:54px;display:grid;place-items:center;font-size:13px;font-weight:700;color:#fff;background:var(--maroon);border-radius:12px}" +
    ".st-actions{display:flex;gap:8px;flex-wrap:wrap}";
  document.head.appendChild(st);

  var host = function () { return $("view-settings"); };
  var fmt = function (c) { return c.split("").join("-"); };
  var field = function (name, label, type, attrs) {
    return '<label>' + label + '<input name="' + name + '" type="' + (type || "text") + '" ' + (attrs || "") + "></label>";
  };
  var pwField = field("currentPassword", "Current password", "password", 'autocomplete="current-password"');
  var codeField = '<label data-codebox hidden>Verification code' +
    '<input name="code" inputmode="numeric" maxlength="6" autocomplete="one-time-code" placeholder="6-digit code"></label>';

  function row(key, title, value, form, btn, save) {
    return '<div class="st-row"><div class="st-top"><div class="t"><b>' + title + "</b><small>" + value + "</small></div>" +
      (form ? '<button type="button" class="st-btn" data-st="toggle" data-key="' + key + '">' + (btn || "Change") + "</button>" : "") + "</div>" +
      (form ? '<form class="st-form" data-form="' + key + '" hidden novalidate autocomplete="off">' + form +
        '<p class="st-err" role="alert"></p><div class="st-actions"><button type="submit" class="st-btn pri">' + (save || "Save") +
        '</button><button type="button" class="st-btn" data-st="toggle" data-key="' + key + '">Cancel</button></div></form>' : "") + "</div>";
  }

  function render() {
    var d = D, mfa = d.mode === "mfa";
    var phone = d.phone ? d.phone.replace(/^\+63(\d{3})(\d{3})(\d{4})$/, "+63 $1 $2 $3") : "Not set";
    var dark = document.documentElement.dataset.theme === "dark";
    var h = '<div class="st"><h2 class="view-title">Settings</h2>';

    h += '<section class="st-card"><h3>Account</h3>' +
      row("profile", "Name and username", esc(d.name) + " · " + (d.username ? "@" + esc(d.username) : "no username yet"),
        field("fullName", "Full name", "text", 'maxlength="120" value="' + esc(d.name) + '"') +
        field("username", "Username", "text", 'maxlength="30" autocapitalize="none" placeholder="letters, numbers, . and _" value="' + esc(d.username) + '"'),
        d.username ? "Change" : "Set") +
      row("email", "Email address", esc(d.email),
        field("email", "New email address", "email", 'autocomplete="email"') + pwField + codeField +
        '<p class="st-note">' + (d.mailCode ? "We’ll email a 6-digit code to the new address to confirm it." : "Email confirmation isn’t set up on this server, so the change applies right after your password check.") + "</p>",
        "Change", "Continue") +
      row("phone", "Phone number", esc(phone),
        '<label>New phone number<input name="phone" type="tel" inputmode="numeric" maxlength="11" placeholder="9XX XXX XXXX" autocomplete="tel-national"></label>' + pwField + codeField +
        '<p class="st-note">' + (d.smsCode ? "We’ll text a 6-digit code to the new number to confirm it." : "Text confirmation isn’t set up on this server, so the change applies right after your password check.") + "</p>",
        "Change", "Continue") +
      "</section>";

    h += '<section class="st-card"><h3>Security</h3>' +
      row("password", "Password", "Use a strong password you don’t use anywhere else.",
        pwField + field("password", "New password", "password", 'autocomplete="new-password"') +
        field("confirm", "Confirm new password", "password", 'autocomplete="new-password"') +
        '<p class="st-note">At least 8 characters with upper and lower case letters, a number and a symbol.</p>');
    if (mfa) {
      h += row("question", "Security question", esc(d.question),
        '<label>Question<select name="question">' + d.questions.map(function (q) {
          return '<option value="' + esc(q) + '"' + (q === d.question ? " selected" : "") + ">" + esc(q) + "</option>";
        }).join("") + "</select></label>" + field("answer", "Your answer", "text", 'maxlength="255"') + pwField);
      h += row("codes", "Backup codes",
        d.codesTotal ? d.codesUnused + " of " + d.codesTotal + " unused. Each code works once to recover your account." : "You haven’t generated any codes yet.",
        pwField + '<p class="st-note">This replaces any backup codes you have now. The new codes are shown once, so save them somewhere safe.</p>',
        d.codesTotal ? "Generate new" : "Generate", "Generate codes");
      if (codes) {
        h += '<div class="st-row"><b style="font-size:13px">Your new backup codes</b><div class="st-codes">' +
          codes.map(function (c) { return '<span class="st-tile">' + fmt(c) + "</span>"; }).join("") + "</div>" +
          '<p class="st-note" style="margin-bottom:10px">Save these now. They’re stored scrambled (hashed) and can’t be shown again.</p>' +
          '<div class="st-actions"><button type="button" class="st-btn" data-st="dl">Download</button>' +
          '<button type="button" class="st-btn" data-st="copy">Copy</button></div></div>';
      }
    }
    h += "</section>";

    h += '<section class="st-card"><h3>Appearance</h3><div class="st-row"><div class="st-top"><div class="t"><b>Dark mode</b></div>' +
      '<button type="button" class="st-btn" data-st="theme">' + (dark ? "Turn off" : "Turn on") + "</button></div></div></section>";

    host().innerHTML = h + "</div>";
  }

  async function load() {
    var r = await Api.get("settings_get");
    if (!r.ok) {
      if (r.status === 401) { window.location.replace("index.html"); return false; }
      host().innerHTML = '<div class="st"><h2 class="view-title">Settings</h2><p class="st-err">' + esc(r.error) + "</p></div>";
      return false;
    }
    D = r;
    render();
    return true;
  }

  async function submit(form) {
    var key = form.dataset.form, err = form.querySelector(".st-err"), btn = form.querySelector(".pri");
    var data = {};
    new FormData(form).forEach(function (v, k) { data[k] = v; });
    err.className = "st-err";
    err.textContent = "";
    if (key === "password" && data.password !== data.confirm) { err.textContent = "The new passwords don’t match."; return; }
    var box = form.querySelector("[data-codebox]");
    if (box && !box.hidden && !data.code) { err.textContent = "Enter the 6-digit code we sent."; return; }
    if (key === "phone") data.phone = String(data.phone || "").replace(/\D/g, "");

    btn.disabled = true;
    var r = await Api.post(ACTIONS[key], data);
    btn.disabled = false;
    if (!r.ok) {
      if (r.status === 401 && r.expired) { window.location.replace("index.html"); return; }
      err.textContent = r.error;
      var el = r.field && form.elements[r.field];
      if (el) el.focus();
      return;
    }
    if (r.needsCode) {
      box.hidden = false;
      box.querySelector("input").focus();
      btn.textContent = "Verify and save";
      err.className = "st-err ok";
      err.textContent = "We sent a 6-digit code to " + r.shown + ". Enter it above.";
      return;
    }
    if (key === "codes") codes = r.codes;
    await load();
    if (typeof toast === "function") toast(DONE[key]);
  }

  function download() {
    var text = "inSight one-time backup codes\nAccount: " + D.email + "\nCreated: " + new Date().toLocaleString() + "\n\n" +
      codes.map(function (c, i) { return (i + 1) + ". " + fmt(c); }).join("\n") +
      "\n\nEach code can be used only once. Keep this file somewhere safe.\n";
    var url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
    var a = document.createElement("a");
    a.href = url;
    a.download = "insight-backup-codes.txt";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  document.addEventListener("click", function (e) {
    var el = e.target.closest("#view-settings [data-st]");
    if (!el) return;
    var act = el.dataset.st;
    if (act === "toggle") {
      var form = host().querySelector('[data-form="' + el.dataset.key + '"]');
      var open = form.hidden;
      host().querySelectorAll(".st-form").forEach(function (f) { f.hidden = true; });
      if (open) { form.reset(); form.hidden = false; var first = form.querySelector("input,select"); if (first) first.focus(); }
    } else if (act === "dl" && codes) {
      download();
    } else if (act === "copy" && codes) {
      navigator.clipboard.writeText(codes.map(fmt).join("\n")).then(
        function () { toast("Copied"); }, function () { toast("Copy failed"); });
    } else if (act === "theme" && typeof applyTheme === "function") {
      applyTheme(document.documentElement.dataset.theme !== "dark");
      render();
    }
  });

  document.addEventListener("submit", function (e) {
    var form = e.target.closest("#view-settings .st-form");
    if (!form) return;
    e.preventDefault();
    submit(form);
  });

  global.Settings = {
    open: function () {
      codes = null;
      host().innerHTML = '<div class="st"><h2 class="view-title">Settings</h2><p class="st-note">Loading…</p></div>';
      load();
    }
  };
})(window);
