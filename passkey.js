/* inSight - browser side of passkeys (WebAuthn). The server (api/webauthn.php) checks everything;
 * the private key never leaves the user's device. Used by signup.html and passkey.html. */
(function (global) {
  "use strict";

  function b64uToBuf(s) {
    s = s.replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    var bin = atob(s), bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes.buffer;
  }

  function bufToB64u(buf) {
    var bytes = new Uint8Array(buf), bin = "";
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function supported() {
    return !!(global.PublicKeyCredential && navigator.credentials && navigator.credentials.create && navigator.credentials.get);
  }

  function friendly(err, adding) {
    var n = err && err.name;
    if (n === "NotAllowedError") return "The passkey prompt was cancelled or timed out. You can try again.";
    if (n === "InvalidStateError") return "This device already has a passkey for this account.";
    if (n === "SecurityError") return "Passkeys only work on a secure (https) site address or http://localhost, not on an IP address.";
    if (n === "NotSupportedError") return "This device or browser can’t " + (adding ? "create" : "use") + " that kind of passkey.";
    return "Something went wrong with the passkey. Please try again.";
  }

  // Add a passkey to the account that was just created (or the logged-in account).
  async function register() {
    if (!supported()) return { ok: false, error: "This browser doesn’t support passkeys." };
    var opt = await Api.post("passkey_reg_options");
    if (!opt.ok) return opt;

    var pk = opt.publicKey;
    pk.challenge = b64uToBuf(pk.challenge);
    pk.user.id = b64uToBuf(pk.user.id);
    pk.excludeCredentials = (pk.excludeCredentials || []).map(function (c) { return { type: c.type, id: b64uToBuf(c.id) }; });

    var cred;
    try {
      cred = await navigator.credentials.create({ publicKey: pk });
    } catch (err) {
      return { ok: false, cancelled: err && err.name === "NotAllowedError", error: friendly(err, true) };
    }
    if (!cred) return { ok: false, error: "No passkey was created. Please try again." };

    var r = cred.response;
    return Api.post("passkey_reg_verify", {
      id: cred.id,
      clientDataJSON: bufToB64u(r.clientDataJSON),
      attestationObject: bufToB64u(r.attestationObject),
      transports: r.getTransports ? r.getTransports() : []
    });
  }

  // Prove who you are with a saved passkey (Forgot password -> Passkey).
  async function authenticate() {
    if (!supported()) return { ok: false, error: "This browser doesn’t support passkeys." };
    var opt = await Api.post("passkey_auth_options");
    if (!opt.ok) return opt;

    var pk = opt.publicKey;
    pk.challenge = b64uToBuf(pk.challenge);
    pk.allowCredentials = (pk.allowCredentials || []).map(function (c) {
      var item = { type: c.type, id: b64uToBuf(c.id) };
      if (c.transports) item.transports = c.transports;
      return item;
    });

    var cred;
    try {
      cred = await navigator.credentials.get({ publicKey: pk });
    } catch (err) {
      return { ok: false, cancelled: err && err.name === "NotAllowedError", error: friendly(err, false) };
    }
    if (!cred) return { ok: false, error: "No passkey was provided. Please try again." };

    var r = cred.response;
    return Api.post("passkey_auth_verify", {
      id: cred.id,
      clientDataJSON: bufToB64u(r.clientDataJSON),
      authenticatorData: bufToB64u(r.authenticatorData),
      signature: bufToB64u(r.signature)
    });
  }

  global.Passkey = { supported: supported, register: register, authenticate: authenticate };
})(window);
