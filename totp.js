/* inSight authenticator helper (browser side, no external libraries).
 *
 * The secret is created, stored (encrypted) and checked on the server (api/index.php).
 * The browser only needs to draw the QR code and format the key for manual entry:
 *
 *   Totp.otpauthUri(email, secret)   -> URI that Google Authenticator / Authy / Microsoft Authenticator accept
 *   Totp.qrSvg(text)                 -> SVG string of a scannable QR code
 *   Totp.formatSecret(secret)        -> "ABCD EFGH ..." for manual entry
 */
(function (global) {
  "use strict";

  var ISSUER = "inSight";
  var PERIOD = 30;
  var DIGITS = 6;

  function formatSecret(secret) {
    return secret.replace(/(.{4})/g, "$1 ").trim();
  }

  function otpauthUri(email, secret) {
    return "otpauth://totp/" + encodeURIComponent(ISSUER) + ":" + encodeURIComponent(email) +
      "?secret=" + secret + "&issuer=" + encodeURIComponent(ISSUER) +
      "&algorithm=SHA1&digits=" + DIGITS + "&period=" + PERIOD;
  }

  // ------------------------------------------------------- QR code (level M)
  // Byte mode, versions 1-10 (up to 213 bytes). Based on the standard
  // ISO/IEC 18004 construction: Reed-Solomon over GF(256), 8 mask patterns.
  var ECC_PER_BLOCK = [10, 16, 26, 18, 24, 16, 18, 22, 22, 26];
  var NUM_BLOCKS    = [1, 1, 1, 2, 2, 4, 4, 4, 5, 5];

  function rawModules(ver) {
    var r = (16 * ver + 128) * ver + 64;
    if (ver >= 2) {
      var n = Math.floor(ver / 7) + 2;
      r -= (25 * n - 10) * n - 55;
      if (ver >= 7) r -= 36;
    }
    return r;
  }

  function gfMul(x, y) {
    var z = 0;
    for (var i = 7; i >= 0; i--) {
      z = (z << 1) ^ ((z >>> 7) * 0x11d);
      z ^= ((y >>> i) & 1) * x;
    }
    return z;
  }

  function rsDivisor(degree) {
    var result = [];
    for (var i = 0; i < degree; i++) result.push(0);
    result[degree - 1] = 1;
    var root = 1;
    for (i = 0; i < degree; i++) {
      for (var j = 0; j < degree; j++) {
        result[j] = gfMul(result[j], root);
        if (j + 1 < degree) result[j] ^= result[j + 1];
      }
      root = gfMul(root, 2);
    }
    return result;
  }

  function rsRemainder(data, divisor) {
    var result = divisor.map(function () { return 0; });
    data.forEach(function (b) {
      var factor = b ^ result.shift();
      result.push(0);
      divisor.forEach(function (c, i) { result[i] ^= gfMul(c, factor); });
    });
    return result;
  }

  function utf8(str) { return Array.from(new TextEncoder().encode(str)); }

  function qrMatrix(text) {
    var data = utf8(text), ver, capBytes;
    for (ver = 1; ver <= 10; ver++) {
      var cap = Math.floor(rawModules(ver) / 8) - ECC_PER_BLOCK[ver - 1] * NUM_BLOCKS[ver - 1];
      var ccBits = ver <= 9 ? 8 : 16;
      if (4 + ccBits + data.length * 8 <= cap * 8) { capBytes = cap; break; }
    }
    if (ver > 10) throw new Error("Text too long for QR");

    // ---- data bits
    var bits = [];
    function push(val, len) { for (var i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1); }
    push(4, 4);
    push(data.length, ver <= 9 ? 8 : 16);
    data.forEach(function (b) { push(b, 8); });
    push(0, Math.min(4, capBytes * 8 - bits.length));
    while (bits.length % 8) bits.push(0);
    var codewords = [];
    for (var i = 0; i < bits.length; i += 8) {
      var v = 0;
      for (var k = 0; k < 8; k++) v = (v << 1) | bits[i + k];
      codewords.push(v);
    }
    for (var pad = 0xec; codewords.length < capBytes; pad ^= 0xec ^ 0x11) codewords.push(pad);

    // ---- error correction + interleave
    var nb = NUM_BLOCKS[ver - 1], eccLen = ECC_PER_BLOCK[ver - 1];
    var rawCw = Math.floor(rawModules(ver) / 8);
    var numShort = nb - (rawCw % nb), shortLen = Math.floor(rawCw / nb);
    var divisor = rsDivisor(eccLen), blocks = [], pos = 0;
    for (i = 0; i < nb; i++) {
      var dat = codewords.slice(pos, pos + shortLen - eccLen + (i < numShort ? 0 : 1));
      pos += dat.length;
      var ecc = rsRemainder(dat, divisor);
      if (i < numShort) dat.push(0);
      blocks.push(dat.concat(ecc));
    }
    var all = [];
    for (i = 0; i < blocks[0].length; i++) {
      for (var j = 0; j < nb; j++) {
        if (i !== shortLen - eccLen || j >= numShort) all.push(blocks[j][i]);
      }
    }

    // ---- draw
    var size = ver * 4 + 17, mod = [], fn = [];
    for (i = 0; i < size; i++) {
      mod.push(new Array(size).fill(false));
      fn.push(new Array(size).fill(false));
    }
    function setFn(x, y, dark) { mod[y][x] = dark; fn[y][x] = true; }
    var bit = function (x, n) { return ((x >>> n) & 1) !== 0; };

    for (i = 0; i < size; i++) { setFn(6, i, i % 2 === 0); setFn(i, 6, i % 2 === 0); }
    function finder(cx, cy) {
      for (var dy = -4; dy <= 4; dy++) for (var dx = -4; dx <= 4; dx++) {
        var dist = Math.max(Math.abs(dx), Math.abs(dy)), x = cx + dx, y = cy + dy;
        if (x >= 0 && x < size && y >= 0 && y < size) setFn(x, y, dist !== 2 && dist !== 4);
      }
    }
    finder(3, 3); finder(size - 4, 3); finder(3, size - 4);

    var align = [];
    if (ver > 1) {
      var n = Math.floor(ver / 7) + 2;
      var step = Math.ceil((ver * 4 + 4) / (n * 2 - 2)) * 2;
      align = [6];
      for (var p = size - 7; align.length < n; p -= step) align.splice(1, 0, p);
    }
    for (i = 0; i < align.length; i++) for (j = 0; j < align.length; j++) {
      if ((i === 0 && j === 0) || (i === 0 && j === align.length - 1) || (i === align.length - 1 && j === 0)) continue;
      for (var dy = -2; dy <= 2; dy++) for (var dx = -2; dx <= 2; dx++) {
        setFn(align[i] + dx, align[j] + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
      }
    }

    function formatBits(mask) {
      var d = (0 << 3) | mask, rem = d; // level M = 0
      for (var q = 0; q < 10; q++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
      var b = ((d << 10) | rem) ^ 0x5412;
      for (q = 0; q <= 5; q++) setFn(8, q, bit(b, q));
      setFn(8, 7, bit(b, 6)); setFn(8, 8, bit(b, 7)); setFn(7, 8, bit(b, 8));
      for (q = 9; q < 15; q++) setFn(14 - q, 8, bit(b, q));
      for (q = 0; q < 8; q++) setFn(size - 1 - q, 8, bit(b, q));
      for (q = 8; q < 15; q++) setFn(8, size - 15 + q, bit(b, q));
      setFn(8, size - 8, true);
    }
    formatBits(0);

    if (ver >= 7) {
      var r = ver;
      for (i = 0; i < 12; i++) r = (r << 1) ^ ((r >>> 11) * 0x1f25);
      var vb = (ver << 12) | r;
      for (i = 0; i < 18; i++) {
        var a = size - 11 + (i % 3), b2 = Math.floor(i / 3);
        setFn(a, b2, bit(vb, i)); setFn(b2, a, bit(vb, i));
      }
    }

    // codewords, zig-zag
    var idx = 0;
    for (var right = size - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5;
      for (var vert = 0; vert < size; vert++) {
        for (j = 0; j < 2; j++) {
          var x = right - j, upward = ((right + 1) & 2) === 0, y = upward ? size - 1 - vert : vert;
          if (!fn[y][x] && idx < all.length * 8) {
            mod[y][x] = bit(all[idx >>> 3], 7 - (idx & 7));
            idx++;
          }
        }
      }
    }

    // masks
    function applyMask(m) {
      for (var y = 0; y < size; y++) for (var x = 0; x < size; x++) {
        var inv;
        switch (m) {
          case 0: inv = (x + y) % 2 === 0; break;
          case 1: inv = y % 2 === 0; break;
          case 2: inv = x % 3 === 0; break;
          case 3: inv = (x + y) % 3 === 0; break;
          case 4: inv = (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0; break;
          case 5: inv = (x * y) % 2 + (x * y) % 3 === 0; break;
          case 6: inv = ((x * y) % 2 + (x * y) % 3) % 2 === 0; break;
          default: inv = ((x + y) % 2 + (x * y) % 3) % 2 === 0;
        }
        if (!fn[y][x] && inv) mod[y][x] = !mod[y][x];
      }
    }

    function penalty() {
      var score = 0, y, x, run, line;
      function lineScore(get) {
        var s = 0, runLen = 1;
        for (var t = 1; t < size; t++) {
          if (get(t) === get(t - 1)) { runLen++; if (runLen === 5) s += 3; else if (runLen > 5) s++; }
          else runLen = 1;
        }
        var str = "";
        for (t = 0; t < size; t++) str += get(t) ? "1" : "0";
        var m;
        var re = /(?=(10111010000|00001011101))/g;
        while ((m = re.exec(str))) { s += 40; re.lastIndex = m.index + 1; }
        return s;
      }
      for (y = 0; y < size; y++) score += lineScore(function (t) { return mod[y][t]; });
      for (x = 0; x < size; x++) score += lineScore(function (t) { return mod[t][x]; });
      for (y = 0; y < size - 1; y++) for (x = 0; x < size - 1; x++) {
        var c = mod[y][x];
        if (c === mod[y][x + 1] && c === mod[y + 1][x] && c === mod[y + 1][x + 1]) score += 3;
      }
      var dark = 0;
      for (y = 0; y < size; y++) for (x = 0; x < size; x++) if (mod[y][x]) dark++;
      score += Math.floor(Math.abs(dark * 20 - size * size * 10) / (size * size)) * 10;
      return score;
    }

    var best = 0, bestScore = Infinity;
    for (var m = 0; m < 8; m++) {
      applyMask(m); formatBits(m);
      var sc = penalty();
      if (sc < bestScore) { bestScore = sc; best = m; }
      applyMask(m);
    }
    applyMask(best); formatBits(best);
    return mod;
  }

  function qrSvg(text) {
    var m = qrMatrix(text), n = m.length, q = 4, d = "";
    for (var y = 0; y < n; y++) for (var x = 0; x < n; x++) {
      if (m[y][x]) d += "M" + (x + q) + " " + (y + q) + "h1v1h-1z";
    }
    var t = n + q * 2;
    return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + t + " " + t +
      '" shape-rendering="crispEdges" role="img" aria-label="Authenticator QR code">' +
      '<rect width="' + t + '" height="' + t + '" fill="#ffffff"/><path d="' + d + '" fill="#111111"/></svg>';
  }

  global.Totp = {
    formatSecret: formatSecret,
    otpauthUri: otpauthUri,
    qrSvg: qrSvg
  };
})(typeof window !== "undefined" ? window : globalThis);
