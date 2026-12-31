// 酷狗音乐 Lite —— YesPlayMusic 插件
//
// 协议逆向自 Salt Player 的 cn.spw.kugou.lite 插件：它的 native sidecar
// (libkugou_server.so) 是 KuGouMusicApi 的 Rust 移植，用「概念版」参数：
// appid=3116、clientver=11440，签名 = MD5(盐 + 排序后的 k=v + 请求体 + 盐)。
// 曲目 id 用 hash|albumId|albumAudioId|时长秒 编码，取流与歌词都从这里还原。

const SALT_LITE = 'LnT6xpN3khm36zse0QzvmgTZ3waWdRSA';
const SALT_WEB = 'NVPh5oo715z5DIWAeQlhMDsWXXQV4hwt';
const APPID = '3116';
const CLIENTVER = '11440';
const SRCAPPID = '2919';
const PLAY_SECRET = '185672dd44712f60bb1736df5a377e82';
const UA = 'Android15-1070-11440-201-0-play-wifi';
const QR_LANDING = 'https://h5.kugou.com/apps/loginQRCode/html/index.html';

// 一页 30 首，和界面上的翻页粒度一致。
const PAGE = 30;
// 歌单接口一页最多给 300 首。
const TRACK_PAGE = 300;

const T = (s) => { try { return host.t(s) || s; } catch (e) { return s; } };

// ── 基础工具 ───────────────────────────────────────────────
const md5 = (s) => host.crypto.md5(String(s));

function randStr(n) {
  const pool = '1234567890ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  let out = '';
  for (let i = 0; i < n; i++) out += pool[Math.floor(Math.random() * pool.length)];
  return out;
}

function uuid() {
  const hex = (n) => Math.floor(Math.random() * Math.pow(16, n)).toString(16).padStart(n, '0');
  return hex(8) + '-' + hex(4) + '-4' + hex(3) + '-a' + hex(3) + '-' + hex(12);
}

// MD5(guid) 的十六进制大整数转十进制字符串。不依赖 BigInt，纯字符串乘法。
function hexToDec(hex) {
  let digits = '0';
  for (const ch of hex.toLowerCase()) {
    const carryInit = parseInt(ch, 16);
    let carry = carryInit;
    let out = '';
    for (let i = digits.length - 1; i >= 0; i--) {
      const v = (digits.charCodeAt(i) - 48) * 16 + carry;
      out = String(v % 10) + out;
      carry = Math.floor(v / 10);
    }
    while (carry > 0) {
      out = String(carry % 10) + out;
      carry = Math.floor(carry / 10);
    }
    digits = out.replace(/^0+(?=\d)/, '');
  }
  return digits;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ── 存储 ──────────────────────────────────────────────────
function load(key, fallback) {
  try {
    const v = host.storage.get(key);
    return v === undefined || v === null ? fallback : v;
  } catch (e) {
    return fallback;
  }
}

function save(key, value) {
  try { host.storage.set(key, value); } catch (e) { /* 存储坏了也不能让播放挂掉 */ }
}

function drop(key) {
  try { host.storage.remove(key); } catch (e) { /* 同上 */ }
}

// 设备标识：dfid 是 24 位随机串，mid 是 guid 的 MD5 十进制；都固定下来。
function dfid() {
  let v = load('dfid', '');
  if (!v) { v = randStr(24); save('dfid', v); }
  return v;
}

function mid() {
  let v = load('mid', '');
  if (!v) { v = hexToDec(md5(uuid())); save('mid', v); }
  return v;
}

// 登录态。
function auth() {
  return { token: String(load('token', '')), userid: String(load('userid', '') || '0') };
}

const loggedIn = () => auth().token !== '';

function setAuth(token, userid) {
  save('token', String(token || ''));
  save('userid', String(userid || ''));
}

function clearAuth() {
  drop('token'); drop('userid'); drop('nickname'); drop('avatar');
}

// ── 签名与请求 ─────────────────────────────────────────────
function sortJoin(params) {
  return Object.keys(params)
    .filter((k) => params[k] !== undefined && params[k] !== null)
    .sort()
    .map((k) => {
      const v = params[k];
      return k + '=' + (typeof v === 'object' ? JSON.stringify(v) : String(v));
    })
    .join('');
}

function signWith(params, salt, data) {
  return md5(salt + sortJoin(params) + (data || '') + salt);
}

function baseParams() {
  const a = auth();
  const p = {
    dfid: dfid(),
    mid: mid(),
    uuid: '-',
    appid: APPID,
    clientver: CLIENTVER,
    clienttime: Math.floor(Date.now() / 1000),
  };
  if (a.token) { p.token = a.token; p.userid = a.userid; }
  return p;
}

function qs(params) {
  return Object.keys(params)
    .filter((k) => params[k] !== undefined && params[k] !== null)
    .map((k) => encodeURIComponent(k) + '=' + encodeURIComponent(String(params[k])))
    .join('&');
}

// ── 纯 JS 的 AES-CBC 与 RSA ───────────────────────────────
// 宿主只给 md5 和 AES-ECB，而云歌单那一族接口要求参数走 RSA、请求体走 AES-CBC，
// 所以这里自带一份最小实现：S 盒用有限域现算，RSA 只用 BigInt 做模幂。
const AES_SBOX = (() => {
  const s = new Uint8Array(256);
  let p = 1;
  let q = 1;
  do {
    p = (p ^ (p << 1) ^ (p & 0x80 ? 0x1b : 0)) & 0xff;
    q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 0xff;
    if (q & 0x80) q ^= 0x09;
    const x = q ^ ((q << 1) | (q >> 7)) ^ ((q << 2) | (q >> 6)) ^ ((q << 3) | (q >> 5)) ^ ((q << 4) | (q >> 4));
    s[p] = (x ^ 0x63) & 0xff;
  } while (p !== 1);
  s[0] = 0x63;
  return s;
})();

const AES_INV = (() => {
  const inv = new Uint8Array(256);
  for (let i = 0; i < 256; i++) inv[AES_SBOX[i]] = i;
  return inv;
})();

const aesXtime = (a) => ((a << 1) ^ (a & 0x80 ? 0x1b : 0)) & 0xff;

function aesMul(a, b) {
  let r = 0;
  while (b) {
    if (b & 1) r ^= a;
    a = aesXtime(a);
    b >>= 1;
  }
  return r & 0xff;
}

function aesExpandKey(key) {
  const nk = key.length / 4;
  const nr = nk + 6;
  const w = new Uint8Array(16 * (nr + 1));
  w.set(key);
  let rcon = 1;
  for (let i = nk; i < 4 * (nr + 1); i++) {
    let t = [w[4 * (i - 1)], w[4 * (i - 1) + 1], w[4 * (i - 1) + 2], w[4 * (i - 1) + 3]];
    if (i % nk === 0) {
      t = [AES_SBOX[t[1]] ^ rcon, AES_SBOX[t[2]], AES_SBOX[t[3]], AES_SBOX[t[0]]];
      rcon = aesXtime(rcon);
    } else if (nk > 6 && i % nk === 4) {
      t = [AES_SBOX[t[0]], AES_SBOX[t[1]], AES_SBOX[t[2]], AES_SBOX[t[3]]];
    }
    for (let j = 0; j < 4; j++) w[4 * i + j] = w[4 * (i - nk) + j] ^ t[j];
  }
  return { w, nr };
}

function aesEncryptBlock(rk, inp) {
  const { w, nr } = rk;
  const s = Uint8Array.from(inp);
  const add = (r) => { for (let i = 0; i < 16; i++) s[i] ^= w[16 * r + i]; };
  add(0);
  for (let r = 1; r <= nr; r++) {
    for (let i = 0; i < 16; i++) s[i] = AES_SBOX[s[i]];
    const t = Uint8Array.from(s);
    for (let c = 0; c < 4; c++) for (let row = 0; row < 4; row++) s[4 * c + row] = t[4 * ((c + row) % 4) + row];
    if (r !== nr) {
      for (let c = 0; c < 4; c++) {
        const a0 = s[4 * c], a1 = s[4 * c + 1], a2 = s[4 * c + 2], a3 = s[4 * c + 3];
        s[4 * c] = aesMul(a0, 2) ^ aesMul(a1, 3) ^ a2 ^ a3;
        s[4 * c + 1] = a0 ^ aesMul(a1, 2) ^ aesMul(a2, 3) ^ a3;
        s[4 * c + 2] = a0 ^ a1 ^ aesMul(a2, 2) ^ aesMul(a3, 3);
        s[4 * c + 3] = aesMul(a0, 3) ^ a1 ^ a2 ^ aesMul(a3, 2);
      }
    }
    add(r);
  }
  return s;
}

function aesDecryptBlock(rk, inp) {
  const { w, nr } = rk;
  const s = Uint8Array.from(inp);
  const add = (r) => { for (let i = 0; i < 16; i++) s[i] ^= w[16 * r + i]; };
  add(nr);
  for (let r = nr - 1; r >= 0; r--) {
    const t0 = Uint8Array.from(s);
    for (let c = 0; c < 4; c++) for (let row = 0; row < 4; row++) s[4 * ((c + row) % 4) + row] = t0[4 * c + row];
    for (let i = 0; i < 16; i++) s[i] = AES_INV[s[i]];
    add(r);
    if (r !== 0) {
      for (let c = 0; c < 4; c++) {
        const a0 = s[4 * c], a1 = s[4 * c + 1], a2 = s[4 * c + 2], a3 = s[4 * c + 3];
        s[4 * c] = aesMul(a0, 14) ^ aesMul(a1, 11) ^ aesMul(a2, 13) ^ aesMul(a3, 9);
        s[4 * c + 1] = aesMul(a0, 9) ^ aesMul(a1, 14) ^ aesMul(a2, 11) ^ aesMul(a3, 13);
        s[4 * c + 2] = aesMul(a0, 13) ^ aesMul(a1, 9) ^ aesMul(a2, 14) ^ aesMul(a3, 11);
        s[4 * c + 3] = aesMul(a0, 11) ^ aesMul(a1, 13) ^ aesMul(a2, 9) ^ aesMul(a3, 14);
      }
    }
  }
  return s;
}

function utf8Bytes(text) {
  return new TextEncoder().encode(String(text));
}

function bytesToUtf8(bytes) {
  return new TextDecoder().decode(bytes);
}

function bytesToB64(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

function bytesToHex(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, '0');
  return s;
}

function b64Bytes(b64) {
  const bin = atob(String(b64).replace(/\s+/g, ''));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function pkcs7Pad(data) {
  const pad = 16 - (data.length % 16);
  const out = new Uint8Array(data.length + pad);
  out.set(data);
  out.fill(pad, data.length);
  return out;
}

// key/iv 都是字符串，按 UTF-8 取字节。
function cbcEncrypt(key, iv, data) {
  const rk = aesExpandKey(utf8Bytes(key));
  const buf = pkcs7Pad(data);
  const out = new Uint8Array(buf.length);
  let prev = utf8Bytes(iv);
  for (let o = 0; o < buf.length; o += 16) {
    const block = new Uint8Array(16);
    for (let i = 0; i < 16; i++) block[i] = buf[o + i] ^ prev[i];
    prev = aesEncryptBlock(rk, block);
    out.set(prev, o);
  }
  return out;
}

function cbcDecrypt(key, iv, data) {
  const rk = aesExpandKey(utf8Bytes(key));
  const out = new Uint8Array(data.length);
  let prev = utf8Bytes(iv);
  for (let o = 0; o < data.length; o += 16) {
    const block = Uint8Array.from(data.subarray(o, o + 16));
    const dec = aesDecryptBlock(rk, block);
    for (let i = 0; i < 16; i++) out[o + i] = dec[i] ^ prev[i];
    prev = block;
  }
  const pad = out[out.length - 1];
  if (pad >= 1 && pad <= 16 && pad <= out.length) return out.subarray(0, out.length - pad);
  return out;
}

// 概念版的 RSA 公钥（1024 位），云歌单的参数 p 要用它加密。
const LITE_RSA_PUB = 'MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDECi0Np2UR87scwrvTr72L6oO01rBbbBPriSDFPxr3Z5syug0O24QyQO8bg27+0+4kBzTBTBOZ/WWU0WryL1JSXRTXLgFVxtzIY41Pe7lPOgsfTCn5kZcvKhYKJesKnnJDNr5/abvTGf+rHG3YRwsCHcQ08/q6ifSioBszvb3QiwIDAQAB';

function derRead(bytes, off) {
  let len = bytes[off + 1];
  let start = off + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + bytes[start + i];
    start += n;
  }
  return { tag: bytes[off], start, end: start + len };
}

function bytesToBig(bytes) {
  let v = 0n;
  for (let i = 0; i < bytes.length; i++) v = (v << 8n) | BigInt(bytes[i]);
  return v;
}

let liteRsaKey = null;

function liteRsa() {
  if (liteRsaKey) return liteRsaKey;
  const der = b64Bytes(LITE_RSA_PUB);
  const outer = derRead(der, 0);          // SEQUENCE
  const alg = derRead(der, outer.start);  // SEQUENCE (algorithm)
  const bits = derRead(der, alg.end);     // BIT STRING
  const inner = derRead(der, bits.start + 1); // 跳过 unused-bits 字节
  const nTlv = derRead(der, inner.start);
  const eTlv = derRead(der, nTlv.end);
  let n = der.subarray(nTlv.start, nTlv.end);
  // INTEGER 是正数时会补一个 0x00，去掉它才是模长的真实字节数。
  while (n.length > 1 && n[0] === 0) n = n.subarray(1);
  liteRsaKey = { n: bytesToBig(n), e: bytesToBig(der.subarray(eTlv.start, eTlv.end)), size: n.length };
  return liteRsaKey;
}

function modPow(base, exp, mod) {
  let result = 1n;
  let b = base % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return result;
}

// RSAES-PKCS1-v1_5，返回大写 hex。
function rsaPkcs1Hex(msg) {
  const k = liteRsa();
  const msgBytes = msg instanceof Uint8Array ? msg : utf8Bytes(msg);
  if (msgBytes.length > k.size - 11) throw new Error('rsa message too long');
  const psLen = k.size - 3 - msgBytes.length;
  const em = new Uint8Array(k.size);
  em[0] = 0x00;
  em[1] = 0x02;
  for (let i = 0; i < psLen; i++) em[2 + i] = Math.floor(Math.random() * 255) + 1;
  em[2 + psLen] = 0x00;
  em.set(msgBytes, 3 + psLen);
  return modPow(bytesToBig(em), k.e, k.n).toString(16).padStart(k.size * 2, '0').toUpperCase();
}

// RSA 无填充加密（酷狗登录 pk 字段），返回大写 hex。
function rsaNoPadHex(msg) {
  const text = typeof msg === 'string' ? msg : JSON.stringify(msg);
  if (typeof host !== 'undefined' && host.crypto && typeof host.crypto.rsaEncrypt === 'function') {
    const pem = '-----BEGIN PUBLIC KEY-----\n' + LITE_RSA_PUB + '\n-----END PUBLIC KEY-----';
    return host.crypto.rsaEncrypt(pem, text, 'none').toUpperCase();
  }
  const k = liteRsa();
  const msgBytes = utf8Bytes(text);
  if (msgBytes.length > k.size) throw new Error('rsa message too long');
  const padded = new Uint8Array(k.size);
  padded.set(msgBytes);
  return modPow(bytesToBig(padded), k.e, k.n).toString(16).padStart(k.size * 2, '0').toUpperCase();
}

function hexToBytes(hex) {
  const clean = String(hex || '').trim();
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function aesHexDecrypt(hexData, tempKey) {
  const key = md5(tempKey).slice(0, 32);
  const iv = key.slice(16);
  let text = '';
  if (typeof host !== 'undefined' && host.crypto && typeof host.crypto.aesCbcDecrypt === 'function') {
    text = host.crypto.aesCbcDecrypt(key, iv, String(hexData || ''));
  } else {
    text = bytesToUtf8(cbcDecrypt(key, iv, hexToBytes(hexData)));
  }
  try { return JSON.parse(text); } catch (e) { return text; }
}

function sha1Hex(str) {
  const bytes = utf8Bytes(str);
  const bitLen = bytes.length * 8;
  const padLen = ((bytes.length + 8) >>> 6) + 1;
  const words = new Uint32Array(padLen * 16);
  for (let i = 0; i < bytes.length; i++) words[i >>> 2] |= bytes[i] << (24 - (i % 4) * 8);
  words[bytes.length >>> 2] |= 0x80 << (24 - (bytes.length % 4) * 8);
  words[words.length - 2] = Math.floor(bitLen / 0x100000000);
  words[words.length - 1] = bitLen >>> 0;
  let h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476, h4 = 0xc3d2e1f0;
  const w = new Uint32Array(80);
  const rol = (v, s) => ((v << s) | (v >>> (32 - s))) >>> 0;
  for (let i = 0; i < words.length; i += 16) {
    for (let j = 0; j < 16; j++) w[j] = words[i + j];
    for (let j = 16; j < 80; j++) w[j] = rol(w[j - 3] ^ w[j - 8] ^ w[j - 14] ^ w[j - 16], 1);
    let a = h0, b = h1, c = h2, d = h3, e = h4;
    for (let j = 0; j < 80; j++) {
      let f, k;
      if (j < 20) { f = (b & c) | (~b & d); k = 0x5a827999; }
      else if (j < 40) { f = b ^ c ^ d; k = 0x6ed9eba1; }
      else if (j < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc; }
      else { f = b ^ c ^ d; k = 0xca62c1d6; }
      const temp = (rol(a, 5) + f + e + k + w[j]) >>> 0;
      e = d; d = c; c = rol(b, 30); b = a; a = temp;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0; h4 = (h4 + e) >>> 0;
  }
  return [h0, h1, h2, h3, h4].map((x) => x.toString(16).padStart(8, '0')).join('');
}

// 关注歌手那族接口：随机 16 位当种子，MD5 后 32 位当 AES-256 key、后 16 位当 iv。
function aesHexKey(text) {
  const tempKey = randStr(16).toLowerCase();
  const key = md5(tempKey).slice(0, 32);
  const iv = key.slice(16);
  const hex = (typeof host !== 'undefined' && host.crypto && typeof host.crypto.aesCbcEncrypt === 'function')
    ? host.crypto.aesCbcEncrypt(key, iv, String(text))
    : bytesToHex(cbcEncrypt(key, iv, utf8Bytes(text)));
  return { key: tempKey, hex };
}

function okRes(r) {
  return !!(r && r.json && (r.json.status === 1 || (r.json.data && r.json.data.status === 1)));
}

/**
 * 调一次酷狗接口。

 * base/router 按逆向出来的各接口归属主机来填；keyHash 用于 /v5/url 的 key。
 */
async function api(path, opt) {
  const o = Object.assign(
    {
      base: 'https://gateway.kugou.com', method: 'GET', params: {}, router: '', headers: {},
      keyHash: '', web: false, data: undefined, bodyBytes: null, b64Body: '', rawBody: '',
      noSign: false, decrypt: null,
    },
    opt || {},
  );
  const p = Object.assign(baseParams(), o.params || {});
  // 云歌单那一族要发密文：要么是原始字节（bodyBytes），要么是密文的 base64 文本（b64Body）。
  let body = '';
  let send;
  if (o.bodyBytes) send = o.bodyBytes;
  else if (o.b64Body) { body = o.b64Body; send = body; }
  else if (o.rawBody) { body = o.rawBody; send = body; }
  else if (o.data !== undefined) { body = JSON.stringify(o.data); send = body; }
  if (o.keyHash) {
    p.key = md5(String(o.keyHash).toLowerCase() + PLAY_SECRET + String(p.appid) + String(p.mid) + String(p.userid || 0));
  }
  // 发原始字节时签名要把字节一起算进去，宿主只给 md5(文本)，所以那条路直接不签名。
  if (!o.noSign) p.signature = signWith(p, o.web ? SALT_WEB : SALT_LITE, body);
  const headers = Object.assign({
    'User-Agent': UA,
    dfid: String(p.dfid),
    mid: String(p.mid),
    clienttime: String(p.clienttime),
    'kg-rc': '1',
    'kg-thash': '5d816a0',
    'kg-rec': '1',
    'kg-rf': 'B9EDA08A64250DEFFBCADDEE00F8F25F',
  }, o.headers || {});
  if (o.router) headers['x-router'] = o.router;
  if (body) headers['content-type'] = 'application/json';
  if (o.bodyBytes) headers['content-type'] = 'application/json;charset=utf-8';
  const url = o.base + path + '?' + qs(p);
  const remaining = Number.isFinite(o.deadline) ? o.deadline - Date.now() : undefined;
  if (remaining <= 0) throw new Error('deadline exceeded');
  const timeout = remaining ? AbortSignal.timeout(Math.min(20000, remaining)) : undefined;
  const signal = o.signal && timeout ? AbortSignal.any([o.signal, timeout]) : o.signal || timeout;
  if (signal?.aborted) throw signal.reason;
  const res = await fetch(url, { method: o.method, headers, body: send, signal });
  let text;
  if (o.decrypt) {
    // 响应也是密文，用同一个 key/iv 解；解不开就当明文读。
    const bytes = new Uint8Array(await res.arrayBuffer());
    text = '';
    if (bytes.length && bytes.length % 16 === 0) {
      try { text = bytesToUtf8(cbcDecrypt(o.decrypt.key, o.decrypt.iv, bytes)); } catch (e) { text = ''; }
    }
    if (!text) text = bytesToUtf8(bytes);
  } else {
    text = await res.text();
  }
  let json = null;
  try { json = JSON.parse(text); } catch (e) { json = null; }
  return { status: res.status, json, text };
}

// 把各种失败都变成一句人话；code 让界面能弹「先登录」。
function fail(message, code) {
  const e = new Error(message);
  if (code) e.code = code;
  return e;
}

function pick(obj, ...keys) {
  for (const k of keys) {
    const v = obj[k];
    if (v !== undefined && v !== null && v !== '') return v;
  }
  return undefined;
}

function img(url, size) {
  const s = url === undefined || url === null ? '' : String(url);
  if (!s) return '';
  return s.replace('{size}', String(size || 400)).replace(/^http:/, 'https:');
}

// 酷狗 CDN（imge.kugou.com / singerimg.kugou.com）去掉 /{size}/ 可直取原图（最高 2048×2048+）。
function imgOriginal(url) {
  const s = url === undefined || url === null ? '' : String(url);
  if (!s) return '';
  const https = s.replace(/^http:/, 'https:');
  if (/^https:\/\/(?:imge|singerimg)\.kugou\.com\//i.test(https)) {
    return https
      .replace('/{size}/', '/')
      .replace(/(\/(?:stdmusic|uploadpic\/softhead|soft\/collection))\/\d+\/(\d{6,8}\/)/, '$1/$2');
  }
  return https.replace('{size}', '1000');
}

// 返回宿主支持的三档缩略图：列表用 240/480 省流秒开，详情页与正在播放大图直取原图。
function imgSet(url) {
  const s = url === undefined || url === null ? '' : String(url);
  if (!s) return undefined;
  const large = imgOriginal(s);
  if (!large) return undefined;
  if (s.includes('{size}') || /^https?:\/\/(?:imge|singerimg)\.kugou\.com\/(?:stdmusic|uploadpic\/softhead|soft\/collection)\//i.test(s)) {
    const sized = (px) => s.includes('{size}')
      ? img(s, px)
      : s.replace(/^http:/, 'https:').replace(/(\/(?:stdmusic|uploadpic\/softhead|soft\/collection))(?:\/\d+)?\/(\d{6,8}\/)/, `$1/${px}/$2`);
    return { small: sized(240), medium: sized(480), large };
  }
  return undefined;
}

// ── 数据归一：酷狗各接口的曲目字段完全不一样，这里统一 ─────
function trackArtists(raw) {
  const out = [];
  const add = (id, name, image) => {
    const n = String(name === undefined || name === null ? '' : name).trim();
    if (!n) return;
    if (out.some((a) => a.name === n)) return;
    const aid = String(id === undefined || id === null ? '' : id);
    // A numeric stage name must not be interpreted as a catalog ID.
    const ref = aid && aid !== '0' ? aid : (/^\d+$|^name:/.test(n) ? 'name:' + n : n);
    out.push({ id: ref, name: n, imageUrl: imgOriginal(image), images: imgSet(image) });
  };
  for (const a of raw.authors || []) add(a.author_id, a.author_name, a.sizable_avatar);
  if (!out.length) for (const a of raw.singerinfo || []) add(a.id || a.singerid, a.name || a.singername, a.avatar);
  if (!out.length) {
    const singers = raw.Singers || raw.singers;
    if (Array.isArray(singers)) for (const a of singers) add(a.id, a.name, a.img);
  }
  if (!out.length && raw.singer && Number(raw.singerid) > 0) add(raw.singerid, raw.singer);
  if (!out.length) {
    const names = String(pick(raw, 'author_name', 'SingerName', 'singername', 'singer') || raw.base?.author_name || '');
    for (const n of names.split(/[、,，]|\s+[\/&]\s+|\s+feat\.?\s+/i)) add('', n);
  }
  return out;
}

function trackDuration(raw, info) {
  for (const ms of [raw.timelen, raw.timelength, raw.time_length, info.duration]) {
    if (Number(ms) > 0) return Math.round(Number(ms));
  }
  for (const seconds of [raw.Duration, raw.duration]) {
    if (Number(seconds) > 0) return Math.round(Number(seconds) * 1000);
  }
  return 0;
}

// 曲目 id：hash|albumId|albumAudioId|时长秒。
function trackId(hash, albumId, audioId, duration) {
  return hash + '|' + albumId + '|' + audioId + '|' + Math.round((duration || 0) / 1000);
}

function parseId(id) {
  const p = String(id).split('|');
  return {
    hash: String(p[0] || ''),
    albumId: Number(p[1] || 0),
    audioId: Number(p[2] || 0),
    seconds: Number(p[3] || 0),
  };
}

// 记住 hash → 曲名，收藏时要回传给酷狗，不然「我喜欢」里是空标题。
const TRACK_META = new Map();

function normArtistPart(s) {
  return String(s || '').toLowerCase().replace(/[\s\p{P}\p{S}]+/gu, '');
}

function splitArtistParts(s) {
  return String(s || '')
    .split(/\s*(?:\/|、|,|，|&|;|；|\+|×|\bfeat\.?\b|\bft\.?\b)\s*/i)
    .map(normArtistPart)
    .filter(Boolean);
}

function stripArtistPrefixFromTitle(name, artists) {
  const trimmed = String(name || '').trim();
  if (!trimmed || !Array.isArray(artists) || !artists.length) return trimmed;
  const credited = new Set();
  for (const a of artists) {
    for (const part of splitArtistParts(a && a.name)) credited.add(part);
  }
  if (!credited.size) return trimmed;
  for (const sep of [' - ', ' — ', ' – ']) {
    const cut = trimmed.indexOf(sep);
    if (cut <= 0) continue;
    const left = trimmed.slice(0, cut).trim();
    const right = trimmed.slice(cut + sep.length).trim();
    if (!right) continue;
    const leftParts = splitArtistParts(left);
    if (leftParts.length > 0 && leftParts.every((p) => credited.has(p))) {
      return right;
    }
  }
  return trimmed;
}

function toTrack(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const info = raw.audio_info || {};
  const base = raw.base || {};
  const albumInfo = raw.album_info || raw.albuminfo || {};
  const trans = raw.trans_param || raw.TransParam || raw.transParam || {};
  const hash = String(
    pick(raw, 'hash', 'FileHash', 'filehash') ||
    pick(info, 'hash', 'hash_128', 'hash_320') ||
    pick(base, 'hash') ||
    pick(raw, 'hash_128', 'hash_320', 'hash_flac') ||
    '',
  ).toLowerCase();
  if (!hash) return null;
  let name = String(
    pick(raw, 'songname', 'SongName', 'name', 'audio_name', 'ori_audio_name', 'filename') ||
    pick(base, 'audio_name') ||
    '',
  ).trim();
  if (!name) return null;
  // 「我喜欢」和别人的歌单里，条目只有 name 字段，而且是「歌手1、歌手2 - 歌名」整串
  // （搜索/专辑接口才有单给曲名的 songname）。不剥掉的话界面上歌手会显示两遍。
  let artists = trackArtists(raw);
  if (artists.length) {
    name = stripArtistPrefixFromTitle(name, artists);
  } else if (name === String(raw.name || raw.filename || '').trim() &&
             !raw.songname && !raw.SongName && !raw.audio_name && !raw.ori_audio_name && !base.audio_name) {
    // Only legacy combined display names imply a credit before the dash.
    const cut = name.indexOf(' - ');
    if (cut > 0) {
      artists = trackArtists({ author_name: name.slice(0, cut) });
      name = name.slice(cut + 3).trim();
    }
  }
  if (!name) return null;
  const albumId = Number(pick(raw, 'album_id', 'AlbumID', 'albumid') || pick(albumInfo, 'id', 'album_id') || pick(base, 'album_id') || 0);
  // 优先取 mixsongid：酷狗收藏数（mget_collect）、评论、歌单写入与播放历史均以 mixsongid 为准。
  const audioId = Number(
    pick(raw, 'mixsongid', 'mixsong_id', 'album_audio_id', 'Audioid', 'audio_id') ||
    pick(base, 'mixsongid', 'album_audio_id', 'audio_id') ||
    0,
  );
  const duration = trackDuration(raw, info);
  const albumName = String(pick(raw, 'album_name', 'AlbumName', 'albumname') || pick(albumInfo, 'album_name', 'name') || '');
  const albumCover = pick(albumInfo, 'cover', 'sizable_cover') ||
    pick(raw, 'sizable_cover', 'Image', 'AlbumImage', 'img', 'cover') ||
    pick(trans, 'union_cover');
  const added = raw.collecttime ? new Date(Number(raw.collecttime) * 1000).toISOString() : '';
  const priv = Number(pick(raw, 'Privilege', 'privilege') || 0);
  if (TRACK_META.size > 2000) TRACK_META.clear();
  TRACK_META.set(hash, name);
  const track = {
    id: trackId(hash, albumId, audioId, duration),
    name,
    artists,
    album: { id: String(albumId || ''), name: albumName, imageUrl: imgOriginal(albumCover), images: imgSet(albumCover) },
    duration,
    url: 'https://www.kugou.com/song/#hash=' + hash + '&album_id=' + albumId,
    added,
  };
  const trackNo = Number(raw.track_no ?? raw.TrackNo);
  const disc = Number(raw.disc_no ?? raw.DiscNo);
  if (trackNo > 0) track.trackNo = trackNo;
  if (disc > 0) track.disc = disc;
  if (raw.isrc || raw.ISRC) track.isrc = String(raw.isrc || raw.ISRC);
  // 酷狗搜索/专辑接口中 Privilege === 5 表示无版权不可播放；保留显示以便加入歌单或换源播放。
  if (priv === 5) track.unavailable = true;
  return track;
}

function toTracks(list) {
  const out = [];
  for (const raw of list || []) {
    const t = toTrack(raw);
    if (t) out.push(t);
  }
  return out;
}

function kugouIntroText(raw) {
  if (!raw || typeof raw !== 'object') return '';
  if (Array.isArray(raw.long_intro) && raw.long_intro.length) {
    const parts = [];
    for (const sec of raw.long_intro) {
      if (!sec) continue;
      const title = String(sec.title || '').trim();
      const content = String(sec.content || '').trim();
      if (title && content) parts.push(title + '\n' + content);
      else if (content) parts.push(content);
    }
    if (parts.length) return parts.join('\n\n');
  }
  const s = pick(raw, 'intro', 'long_intro', 'description');
  return typeof s === 'string' ? s.trim() : '';
}

function toAlbum(raw) {
  const cover = pick(raw, 'sizable_cover', 'cover', 'img', 'Image', 'album_cover') || pick(raw.album_info || {}, 'cover');
  const artists = trackArtists(raw);
  const id = pick(raw, 'album_id', 'AlbumID', 'albumid', 'id');
  const rawType = String(pick(raw, 'type', 'album_type') || '').toLowerCase();
  const kind = rawType.includes('单曲') || rawType.includes('single') ? 'single'
    : rawType.includes('ep') || rawType.includes('迷你') ? 'ep'
    : rawType.includes('精选') || rawType.includes('合辑') || rawType.includes('compilation') ? 'compilation'
    : 'album';
  const out = {
    id: String(id === undefined ? '' : id),
    name: String(pick(raw, 'album_name', 'AlbumName', 'albumname', 'name') || ''),
    imageUrl: imgOriginal(cover),
    images: imgSet(cover),
    artists,
    released: String(pick(raw, 'publish_date', 'publish_time', 'PublishDate') || ''),
    trackCount: Number(pick(raw, 'songcount', 'song_count', 'track_count') || 0),
    kind,
  };
  const desc = kugouIntroText(raw);
  if (desc) out.description = desc;
  return out;
}

function toArtist(raw) {
  const id = pick(raw, 'author_id', 'AuthorId', 'singerid', 'id');
  const avatar = pick(raw, 'sizable_avatar', 'Avatar', 'img', 'avatar');
  const out = {
    id: String(id === undefined ? '' : id),
    name: String(pick(raw, 'author_name', 'AuthorName', 'SingerName', 'name') || ''),
    imageUrl: imgOriginal(avatar),
    images: imgSet(avatar),
    following: false,
  };
  const desc = kugouIntroText(raw);
  if (desc) out.description = desc;
  return out;
}

function toPlaylist(raw) {
  const gid = String(pick(raw, 'global_collection_id', 'parent_global_collection_id', 'gid') || '');
  const listid = pick(raw, 'listid', 'list_create_listid', 'specialid');
  const userid = pick(raw, 'list_create_userid', 'suid', 'userid') || auth().userid;
  const id = gid || ('collection_3_' + userid + '_' + (listid === undefined ? 0 : listid) + '_0');
  const cover = pick(raw, 'pic', 'img', 'cover', 'sizable_cover');
  return {
    id,
    name: String(pick(raw, 'name', 'specialname', 'listname', 'title') || ''),
    imageUrl: imgOriginal(cover),
    images: imgSet(cover),
    description: String(pick(raw, 'intro', 'description') || ''),
    owner: String(pick(raw, 'list_create_username', 'nickname', 'singername') || ''),
    subtitle: '',
    trackCount: Number(pick(raw, 'count', 'song_count', 'songcount', 'percount') || 0),
    plays: Number(pick(raw, 'playcount', 'play_count', 'total_play_count', 'play_times') || 0),
    // 酷狗对自建歌单也常给 is_mine=0，所以按「type=0 且创建者是自己」判。
    mine: Number(raw.is_mine || 0) === 1 ||
      (Number(raw.type || 0) === 0 && String(pick(raw, 'list_create_userid', 'suid') || '') === auth().userid),
    saved: false,
    fixed: false,
    tracks: [],
  };
}

// ── 接口封装 ──────────────────────────────────────────────
async function searchSongs(keyword, page, pagesize, deadline, signal) {
  const r = await api('/v2/search/song', {
    deadline, signal,
    base: 'https://complexsearch.kugou.com',
    router: 'complexsearch.kugou.com',
    params: {
      keyword, page, pagesize,
      platform: 'AndroidFilter', iscorrection: 1, privilegefilter: 0, area_code: 1, dopicfull: 1, clientver: 201,
    },
  });
  if (r.status !== 200 || !r.json?.data) throw new Error('search HTTP ' + r.status);
  const data = (r.json && r.json.data) || {};
  return { lists: data.lists || [], total: Number(data.total || 0) };
}

async function searchAlbums(keyword, page, pagesize, deadline, signal) {
  const r = await api('/v1/search/album', {
    deadline, signal,
    base: 'https://complexsearch.kugou.com',
    router: 'complexsearch.kugou.com',
    params: { albumhide: 0, iscorrection: 1, keyword, nocollect: 0, page, pagesize, platform: 'AndroidFilter' },
  });
  if (r.status !== 200 || !r.json?.data) throw new Error('search HTTP ' + r.status);
  const data = (r.json && r.json.data) || {};
  return { lists: data.lists || [], total: Number(data.total || 0) };
}

async function searchArtists(keyword, page, pagesize) {
  const r = await api('/v1/search/author', {
    base: 'https://complexsearch.kugou.com',
    router: 'complexsearch.kugou.com',
    params: { albumhide: 0, iscorrection: 1, keyword, nocollect: 0, page, pagesize, platform: 'AndroidFilter' },
  });
  const data = (r.json && r.json.data) || {};
  return { lists: data.lists || [], total: Number(data.total || 0) };
}

async function searchPlaylists(keyword, page, pagesize) {
  const r = await api('/v1/search/special', {
    base: 'https://complexsearch.kugou.com',
    router: 'complexsearch.kugou.com',
    params: { albumhide: 0, iscorrection: 1, keyword, nocollect: 0, page, pagesize, platform: 'AndroidFilter' },
  });
  const data = (r.json && r.json.data) || {};
  return { lists: data.lists || [], total: Number(data.total || 0) };
}

async function albumInfo(id, signal) {
  const r = await api('/kmr/v2/albums', {
    signal,
    method: 'POST',
    router: 'openapi.kugou.com',
    headers: { 'kg-tid': '255' },
    data: {
      data: [{ album_id: Number(id) || id }],
      is_buy: 0,
      fields: 'album_id,album_name,publish_date,sizable_cover,intro,language,is_publish,heat,type,quality,authors,exclusive,author_name,trans_param',
    },
  });
  const data = (r.json && r.json.data) || [];
  return Array.isArray(data) ? data[0] || {} : data;
}

async function albumSongs(id, page, pagesize, signal) {
  const r = await api('/v1/album_audio/lite', {
    signal,
    method: 'POST',
    router: 'openapi.kugou.com',
    headers: { 'kg-tid': '255' },
    data: { album_id: Number(id) || id, is_buy: '', page, pagesize },
  });
  const data = (r.json && r.json.data) || {};
  return { songs: toTracks(data.songs || []), total: Number(data.total || (data.songs || []).length) };
}

async function artistInfo(id) {
  const r = await api('/kmr/v3/author', {
    method: 'POST',
    router: 'openapi.kugou.com',
    headers: { 'kg-tid': '36' },
    data: { author_id: Number(id) || id },
  });
  return (r.json && r.json.data) || {};
}

async function artistSongsPage(id, page, pagesize, sort) {
  const clienttime = Math.floor(Date.now() / 1000);
  const r = await api('/kmr/v1/audio_group/author', {
    method: 'POST',
    router: 'openapi.kugou.com',
    headers: { 'kg-tid': '220' },
    data: {
      appid: Number(APPID),
      clientver: Number(CLIENTVER),
      mid: mid(),
      clienttime,
      key: md5(APPID + SALT_LITE + CLIENTVER + clienttime),
      author_id: Number(id) || id,
      pagesize,
      page,
      sort: sort === 'new' || sort === 'time' ? 2 : 1,
      area_code: 'all',
    },
  });
  if (r.status !== 200 || !r.json || Number(r.json.status) === 0 || Number(r.json.error_code) > 0) {
    if ([20028, 20029].includes(Number(r.json?.error_code))) throw fail(T('请先登录酷狗账号'), 'signIn');
    throw new Error('artistSongs HTTP ' + r.status);
  }
  const data = r.json.data || [];
  const list = Array.isArray(data) ? data : data.list || data.info || [];
  const songs = toTracks(list);
  // 这个接口的条目里没有歌手 id，只有名字；按当前歌手页补一句，免得点歌手又走搜索。
  const me = String(id);
  for (const s of songs) {
    if (s.artists.length === 1 && !/^\d+$/.test(s.artists[0].id)) s.artists[0].id = me;
  }
  return { songs, total: Number(r.json && r.json.total) || list.length };
}

async function artistAlbumsPage(id, page, pagesize) {
  const r = await api('/kmr/v1/author/albums', {
    method: 'POST',
    router: 'openapi.kugou.com',
    headers: { 'kg-tid': '36' },
    data: { author_id: Number(id) || id, pagesize, page, sort: 1, category: 1, area_code: 'all' },
  });
  const data = (r.json && r.json.data) || [];
  const list = Array.isArray(data) ? data : data.list || data.info || [];
  return { albums: list.map(toAlbum), total: Number(r.json && r.json.total) || list.length };
}

async function loadAllArtistAlbums(id) {
  const pageSize = 50;
  const first = await artistAlbumsPage(id, 1, pageSize);
  const albums = first.albums.slice();
  const total = first.total || albums.length;
  if (first.albums.length > 0 && total > first.albums.length) {
    const maxPage = Math.min(10, Math.ceil(total / pageSize));
    const pages = [];
    for (let p = 2; p <= maxPage; p++) pages.push(p);
    const rest = await Promise.all(pages.map((p) => artistAlbumsPage(id, p, pageSize).catch(() => ({ albums: [] }))));
    const seen = new Set(albums.map((a) => a.id));
    for (const part of rest) {
      for (const a of part.albums || []) {
        if (a && a.id && !seen.has(a.id)) {
          seen.add(a.id);
          albums.push(a);
        }
      }
    }
  }
  return albums;
}

async function listInfo(gid) {
  const a = auth();
  const r = await api('/v3/get_list_info', {
    method: 'POST',
    router: 'pubsongs.kugou.com',
    data: { data: [{ global_collection_id: gid }], userid: Number(a.userid) || 0, token: a.token },
  });
  const data = (r.json && r.json.data) || [];
  const one = Array.isArray(data) ? data[0] : data;
  return one || {};
}

// 旧歌单接口对无版权/下架歌曲只给一条 { fileid, shield } 的占位记录（没有 hash、没有歌名）。
// 云歌单新接口 /v4/get_list_all_file_v3 仍保留它们的歌名、歌手和时长。这里取回元数据，
// 把占位条目按原顺序补回列表，并设置 Track.unavailable —— 宿主会显示成灰色、不能双击播放。
const CLOUD_LIST_META_TTL = 5 * 60 * 1000;
const cloudListMetaCache = new Map();
const cloudListMetaInFlight = new Map();

function cachedListHint(gid) {
  const g = String(gid || '');
  if (!g) return null;
  const lists = (myListsCache && myListsCache.lists) || [];
  let entry = lists.find((x) => x && String(x.list_create_gid || '') === g);
  if (!entry) {
    const parts = g.split('_');
    if (parts.length >= 5 && parts[0] === 'collection' && String(parts[2]) === String(auth().userid)) {
      const lid = Number(parts[3]) || 0;
      entry = lists.find((x) => x && Number(x.listid) === lid);
    }
  }
  if (!entry) return null;
  return {
    count: Number(pick(entry, 'count', 'song_count', 'songcount', 'percount') || 0),
    type: Number(entry.type || 0) === 1 ? 1 : 0,
  };
}

function isOwnCloudList(gid) {
  const g = String(gid || '');
  const a = auth();
  if (!a.token || !listIdOf(g)) return false;
  if (g.indexOf('collection_3_' + String(a.userid) + '_') === 0) return true;
  return !!cachedListHint(g);
}

async function cloudListMeta(gid, opt) {
  const key = String(gid || '');
  const hit = cloudListMetaCache.get(key);
  if (hit && Date.now() - hit.at < CLOUD_LIST_META_TTL) return hit.map;
  if (cloudListMetaInFlight.has(key)) return await cloudListMetaInFlight.get(key);

  const task = (async () => {
    const map = new Map();
    const listid = listIdOf(key);
    const a = auth();
    if (listid && a.token) {
      const fetchPage = async (type, page) => {
        try {
          const r = await api('/v4/get_list_all_file_v3', {
            method: 'POST',
            router: CLOUD_ROUTER,
            data: {
              listid, userid: Number(a.userid) || 0, type, page, pagesize: TRACK_PAGE,
              area_code: 1, allplatform: 1, show_cover: 1, token: a.token,
            },
          });
          return (r.json && r.json.data) || {};
        } catch (e) {
          return {};
        }
      };
      const hint = opt || cachedListHint(key) || {};
      const knownCount = Number(hint.count || 0);
      const preferred = Number(hint.type || 0) === 1 ? 1 : 0;
      const types = preferred === 1 ? [1, 0] : [0, 1];
      for (const type of types) {
        const initPages = knownCount > TRACK_PAGE && type === preferred
          ? Math.min(20, Math.ceil(knownCount / TRACK_PAGE))
          : 1;
        const pageNums = [];
        for (let p = 1; p <= initPages; p++) pageNums.push(p);
        const batch = await Promise.all(pageNums.map((p) => fetchPage(type, p)));
        const first = batch[0] || {};
        const info = first.info || [];
        if (!info.length) continue;
        for (const data of batch) {
          for (const row of data.info || []) {
            if (row && row.fileid) map.set(Number(row.fileid), row);
          }
        }
        const total = Number(first.count || 0);
        const totalPages = info.length >= TRACK_PAGE && total > info.length
          ? Math.min(20, Math.ceil(total / TRACK_PAGE))
          : initPages;
        if (totalPages > initPages) {
          const extra = [];
          for (let p = initPages + 1; p <= totalPages; p++) extra.push(p);
          const rest = await Promise.all(extra.map((p) => fetchPage(type, p)));
          for (const data of rest) {
            for (const row of data.info || []) {
              if (row && row.fileid) map.set(Number(row.fileid), row);
            }
          }
        }
        break;
      }
    }
    cloudListMetaCache.set(key, { at: Date.now(), map });
    return map;
  })();

  cloudListMetaInFlight.set(key, task);
  try {
    return await task;
  } finally {
    cloudListMetaInFlight.delete(key);
  }
}

function placeholderTrack(row) {
  if (!row) return null;
  const copy = Object.assign({}, row);
  // 云歌单接口的 name 是「歌手 - 歌名.mp3」这个原始文件名；去掉后缀后，toTrack 会拆出歌手。
  copy.name = String(copy.name || '').replace(/\.[A-Za-z0-9]{2,5}$/, '');
  if (copy.albuminfo) copy.album_info = copy.albuminfo;
  if (copy.cover) copy.sizable_cover = copy.cover;
  const t = toTrack(copy);
  if (!t) return null;
  t.unavailable = true;
  return t;
}


// ── 跨源占位曲目元数据 ─────────────────────────────────────
// 在其他音乐源（网易云、小林/QQ 等任意已安装插件）中右键把歌曲强行加入酷狗自建歌单时，
// 酷狗云歌单只保存确定性哈希占位条目，不保留原音源信息与封面。这里只存显式跨源加歌的
// 通用映射（hash → {source, id, name, artist, album, albumId, cover, duration, explicit: true}），
// 读回歌单时还原封面并标记 fallback 委托给原音源；常规无版权曲目的跨平台补源统一由宿主在
// 全部已启用音源之间自动完成，插件本身不再硬编码访问网易云接口。
const EXTERNAL_TRACKS_KEY = 'externalTracks';
const LEGACY_FALLBACK_KEY = 'neteaseFallback';

function externalTrackMap() {
  const out = {};
  const legacy = load(LEGACY_FALLBACK_KEY, {});
  if (legacy && typeof legacy === 'object' && !Array.isArray(legacy)) {
    for (const [k, v] of Object.entries(legacy)) {
      if (v && v.explicit && v.id) out[String(k).toLowerCase()] = v;
    }
  }
  const cur = load(EXTERNAL_TRACKS_KEY, {});
  if (cur && typeof cur === 'object' && !Array.isArray(cur)) {
    for (const [k, v] of Object.entries(cur)) {
      if (v && v.explicit && v.id) out[String(k).toLowerCase()] = v;
    }
  }
  return out;
}

function externalTrackForHash(hash) {
  const h = String(hash || '').toLowerCase();
  if (!h) return null;
  const v = externalTrackMap()[h];
  return v && v.explicit && v.id ? v : null;
}

function applyExternalTrackMeta(t, hit) {
  delete t.unavailable;
  const src = String(hit.source || 'netease').trim() || 'netease';
  t.fallback = { source: src, id: String(hit.id) };
  if (hit.name) {
    t.name = String(hit.name).trim();
  }
  if (Array.isArray(hit.artistItems) && hit.artistItems.length) {
    t.artists = hit.artistItems
      .filter((a) => a && String(a.name || '').trim())
      .map((a) => ({ id: String(a.id || '').trim(), name: String(a.name || '').trim(), imageUrl: '' }));
  } else if (hit.artist && (!Array.isArray(t.artists) || !t.artists.length || t.artists.every((a) => !a || !a.id))) {
    t.artists = String(hit.artist)
      .split(/[、/]/)
      .map((s) => s.trim())
      .filter(Boolean)
      .map((name) => ({ id: '', name, imageUrl: '' }));
  }
  if (!t.album || typeof t.album !== 'object') t.album = { id: '', name: '', imageUrl: '' };
  if (hit.cover) {
    t.album.imageUrl = hit.cover;
    delete t.album.images;
  }
  if (hit.album) {
    t.album.name = String(hit.album).trim();
  }
  if (hit.albumId) {
    t.album.id = String(hit.albumId).trim();
  }
}

function attachExternalTracks(tracks) {
  if (!Array.isArray(tracks) || !tracks.length) return;
  const map = externalTrackMap();
  for (const t of tracks) {
    if (!t) continue;
    const hash = parseId(t.id).hash.toLowerCase();
    if (!hash) continue;
    const entry = map[hash];
    if (!entry || !entry.explicit || !entry.id) continue;
    applyExternalTrackMeta(t, entry);
  }
}

async function tracksFromListPage(gid, raw, cloudPromise) {
  let out;
  if (!raw.some((s) => s && !s.hash && s.fileid)) {
    out = toTracks(raw);
  } else {
    const meta = await (cloudPromise || cloudListMeta(gid).catch(() => null));
    if (!meta || !meta.size) {
      out = toTracks(raw);
    } else {
      out = [];
      for (const s of raw) {
        const t = toTrack(s) || placeholderTrack(meta.get(Number(s.fileid)));
        if (t) out.push(t);
      }
    }
  }
  if (out.some((t) => t && (t.unavailable || !(t.album && t.album.imageUrl)))) {
    await recheckMainAppAvailability(out);
  }
  attachExternalTracks(out);
  return out;
}

// 歌单里的歌：一页最多 300 首，begin_idx 是「已拿到的条数」。
async function listTracksRaw(gid, begin, pagesize) {
  // 这个接口不能带 x-router，带了网关就 404。
  const r = await api('/pubsongs/v2/get_other_list_file_nofilt', {
    params: {
      area_code: 1,
      begin_idx: begin,
      plat: 1,
      type: 1,
      mode: 1,
      personal_switch: 1,
      pagesize,
      global_collection_id: gid,
    },
  });
  const data = (r.json && r.json.data) || {};
  const raw = Array.isArray(data.songs) ? data.songs : [];
  const count = Number(data.count || 0);
  const missing = !okRes(r) || (!Array.isArray(data.songs) && Number(data.count) !== 0) ||
    (!begin && !raw.length && count > 0);
  return { raw, count, missing };
}

// An unsuccessful public-list response is not an empty playlist. Read a
// fresh owner snapshot and require all native file IDs before using it for
// membership, delete prechecks or post-write confirmation.
async function ownerFiles(gid, expected = 0) {
  const a = auth();
  const listid = listIdOf(gid);
  const unavailable = () => fail(T('这个歌单打不开'), 'unavailable');
  if (!a.token || !listid || !String(gid).startsWith('collection_3_' + a.userid + '_')) throw unavailable();
  const files = new Map();
  let total;
  for (let page = 1; page <= 20; page++) {
    const r = await api('/v4/get_list_all_file_v3', {
      method: 'POST', router: CLOUD_ROUTER,
      data: { listid, userid: Number(a.userid), type: 0, page, pagesize: TRACK_PAGE,
        area_code: 1, allplatform: 1, show_cover: 1, token: a.token },
    });
    const data = r.json && r.json.data;
    if (!okRes(r) || !data || data.count == null ||
        (!Array.isArray(data.info) && !(data.info == null && data.count === 0)) ||
        a.userid !== auth().userid || a.token !== auth().token) throw unavailable();
    const count = Number(data.count);
    if (!Number.isSafeInteger(count) || count < expected || (page > 1 && count !== total)) throw unavailable();
    total = count;
    for (const row of data.info || []) {
      const id = Number(row?.fileid);
      if (!Number.isSafeInteger(id) || id <= 0 || files.has(id) || !row.hash) throw unavailable();
      files.set(id, { ...row, name: String(row.name || '').replace(/\.[a-z0-9]{2,5}$/i, '') });
    }
    if (files.size === total) return [...files.values()];
    if (!data.info?.length || files.size > total) break;
  }
  throw unavailable();
}

async function loadListTracks(gid, limit) {
  const max = limit || 6;
  const hint = cachedListHint(gid);
  const knownCount = hint ? hint.count : 0;
  const initPages = knownCount > TRACK_PAGE ? Math.min(max, Math.ceil(knownCount / TRACK_PAGE)) : 1;
  const begins = [];
  for (let i = 0; i < initPages; i++) begins.push(i * TRACK_PAGE);

  // 对自己的云歌单同步并行发起 cloudListMeta，把「分页 + 云歌单补全」从 4 轮串行压成 1 轮并行。
  const cloudPromise = isOwnCloudList(gid)
    ? cloudListMeta(gid, hint).catch(() => null)
    : null;

  const firstBatch = await Promise.all(begins.map((b) => listTracksRaw(gid, b, TRACK_PAGE)));
  if (firstBatch.some(page => page.missing)) {
    const files = await ownerFiles(gid, firstBatch[0].count);
    return { tracks: await tracksFromListPage(gid, files), total: files.length, recovered: true };
  }
  const allRaw = [];
  let count = 0;
  for (const page of firstBatch) {
    if (page.count) count = page.count;
    if (page.raw.length) allRaw.push(...page.raw);
  }
  const firstLen = (firstBatch[0] && firstBatch[0].raw.length) || 0;
  if (firstLen > 0 && count > allRaw.length && initPages < max) {
    const step = firstLen;
    const more = [];
    for (let i = initPages; i < max && i * step < count; i++) {
      more.push(i * step);
    }
    if (more.length) {
      const rest = await Promise.all(more.map((b) => listTracksRaw(gid, b, TRACK_PAGE)));
      for (const page of rest) {
        if (page.missing) {
          const files = await ownerFiles(gid, count);
          return { tracks: await tracksFromListPage(gid, files), total: files.length, recovered: true };
        }
        if (page.count) count = page.count;
        if (page.raw.length) allRaw.push(...page.raw);
      }
    }
  }
  const tracks = await tracksFromListPage(gid, allRaw, cloudPromise);
  return { tracks, total: count || tracks.length };
}

async function rankList() {
  const r = await api('/ocean/v6/rank/list', { params: { plat: 2, withsong: 1, parentid: 0 } });
  const info = ((r.json && r.json.data) || {}).info || [];
  return info.map((x) => ({
    id: String(x.rankid || x.id),
    name: String(x.rankname || ''),
    imageUrl: img(x.banner_9 || x.img_9 || x.album_img_9 || x.imgurl, 400),
    trackCount: Number(x.songinfo ? (x.songinfo.count || 0) : 0),
    plays: Number(x.play_times || 0),
    description: String(x.intro || ''),
  }));
}

async function rankSongs(rankId, page, pagesize) {
  const r = await api('/openapi/kmr/v2/rank/audio', {
    method: 'POST',
    headers: { 'kg-tid': '369' },
    data: {
      show_portrait_mv: 1, show_type_total: 1, filter_original_remarks: 1,
      area_code: 1, pagesize, rank_cid: 0, type: 1, page, rank_id: Number(rankId) || rankId,
    },
  });
  const data = (r.json && r.json.data) || {};
  return { songs: toTracks(data.songlist || []), total: Number(data.total || (data.songlist || []).length) };
}

const DAILY_PLAYLIST = /^daily-recommendations-\d{4}-\d{2}-\d{2}$/;
const DAILY_CACHE_TTL = 5 * 60 * 1000;
let dailySongsCache = { key: '', at: 0, value: null };

function dailyPlaylistId() {
  return 'daily-recommendations-' + new Date(Date.now() + 8 * 60 * 60 * 1000).toISOString().slice(0, 10);
}

async function dailySongs() {
  const a = auth();
  const cacheKey = String(a.userid || '') + '|' + dailyPlaylistId();
  if (dailySongsCache.key === cacheKey && dailySongsCache.value && Date.now() - dailySongsCache.at < DAILY_CACHE_TTL) {
    return dailySongsCache.value;
  }
  const r = await api('/everyday_song_recommend', {
    method: 'POST',
    router: 'everydayrec.service.kugou.com',
    data: { platform: 'android', userid: Number(a.userid) || 0 },
  });
  const data = (r.json && r.json.data) || {};
  const value = { tracks: toTracks(data.song_list || []), cover: img(data.cover_img_url, 600) };
  if (value.tracks.length) {
    dailySongsCache = { key: cacheKey, at: Date.now(), value };
  }
  return value;
}

const PLAYLIST_COVERS_KEY = 'playlistCovers';
const PLAYLIST_COVERS_FILE = 'playlist-covers.json';
const PLAYLIST_COVERS_LIMIT = 500;
let playlistCoversCache = null;

function cacheStoreApi() {
  return typeof host !== 'undefined' && host && host.cache &&
    typeof host.cache.readText === 'function' && typeof host.cache.write === 'function'
    ? host.cache : null;
}

function persistCovers(map, cache) {
  // JSON object keys reorder integer IDs. Pairs preserve access order across restarts.
  const pairs = Array.from(map.entries());
  if (cache) cache.write(PLAYLIST_COVERS_FILE, JSON.stringify(pairs));
  else host.storage.set(PLAYLIST_COVERS_KEY, pairs);
}

function cleanupLegacyKugouStorage() {
  const legacy = host.storage.get(LEGACY_FALLBACK_KEY);
  if (!legacy || typeof legacy !== 'object' || Array.isArray(legacy)) return;
  const entries = Object.entries(legacy).filter(([, v]) => v && v.explicit && v.id);
  if (entries.length) {
    const current = host.storage.get(EXTERNAL_TRACKS_KEY);
    if (current != null && (typeof current !== 'object' || Array.isArray(current))) return;
    const merged = Object.assign({}, current);
    for (const [k, v] of entries) {
      const key = String(k).toLowerCase();
      if (!merged[key]) merged[key] = v;
    }
    // Migrate explicit entries without counting two copies against the quota.
    if (typeof host.storage.replace === 'function') {
      host.storage.replace(LEGACY_FALLBACK_KEY, EXTERNAL_TRACKS_KEY, merged);
      return;
    }
    // Older hosts still read both formats. A failed write must leave the source intact.
    host.storage.set(EXTERNAL_TRACKS_KEY, merged);
  }
  host.storage.remove(LEGACY_FALLBACK_KEY);
}

function playlistCoverMap() {
  if (playlistCoversCache) return playlistCoversCache;
  try { cleanupLegacyKugouStorage(); } catch (_) { /* Both formats remain readable. */ }
  const cache = cacheStoreApi();
  const map = new Map();
  function merge(value) {
    if (!value || typeof value !== 'object') return;
    for (const pair of Array.isArray(value) ? value : Object.entries(value)) {
      if (!Array.isArray(pair) || typeof pair[1] !== 'string') continue;
      const key = String(pair[0]);
      map.delete(key);
      map.set(key, pair[1]);
    }
  }
  const legacy = load(PLAYLIST_COVERS_KEY, null);
  merge(legacy);
  if (cache) {
    try { merge(JSON.parse(cache.readText(PLAYLIST_COVERS_FILE) || 'null')); } catch (_) {}
  }
  const oversized = map.size > PLAYLIST_COVERS_LIMIT;
  while (map.size > PLAYLIST_COVERS_LIMIT) map.delete(map.keys().next().value);
  if ((legacy && cache) || oversized) {
    try {
      persistCovers(map, cache);
      if (cache && legacy) host.storage.remove(PLAYLIST_COVERS_KEY);
    } catch (_) { /* Retry migration on the next load. */ }
  }
  playlistCoversCache = map;
  return map;
}

function rememberPlaylistCover(id, cover) {
  const pid = String(id || '').trim();
  const url = String(cover || '').trim();
  if (!pid || !url) return;
  const map = playlistCoverMap();
  map.delete(pid);
  map.set(pid, url);
  if (map.size > PLAYLIST_COVERS_LIMIT) map.delete(map.keys().next().value);
  try { persistCovers(map, cacheStoreApi()); } catch (_) { /* Optional cache. */ }
}

function firstTrackCover(tracks) {
  for (const t of tracks || []) {
    const u = t && t.album && String(t.album.imageUrl || '').trim();
    if (u) return u;
  }
  return '';
}

function sortCloudLists(lists) {
  if (!Array.isArray(lists) || lists.length <= 1) return Array.isArray(lists) ? lists : [];
  return lists
    .map((item, idx) => ({ item, idx }))
    .sort((a, b) => {
      const ta = Number(a.item && a.item.type || 0);
      const tb = Number(b.item && b.item.type || 0);
      if (ta !== tb) return ta - tb;
      const fa = Number(a.item && a.item.is_def || 0) > 0 ? 0 : 1;
      const fb = Number(b.item && b.item.is_def || 0) > 0 ? 0 : 1;
      if (fa !== fb) return fa - fb;
      const sa = a.item && a.item.sort !== undefined && a.item.sort !== null && a.item.sort !== '' ? Number(a.item.sort) : NaN;
      const sb = b.item && b.item.sort !== undefined && b.item.sort !== null && b.item.sort !== '' ? Number(b.item.sort) : NaN;
      const aValid = Number.isFinite(sa);
      const bValid = Number.isFinite(sb);
      if (aValid && bValid && sa !== sb) return sa - sb;
      if (aValid !== bValid) return aValid ? -1 : 1;
      return a.idx - b.idx;
    })
    .map((x) => x.item);
}

async function myPlaylists() {
  const a = auth();
  const all = await allLists(true);
  const coverCache = playlistCoverMap();
  let touched = false;
  const out = sortCloudLists(all.lists).map((x) => {
    const p = toPlaylist(x);
    // 歌单 id 一律用自己这一侧的 listid，写操作（改名/删除/加歌）都靠它定位。
    p.id = 'collection_3_' + a.userid + '_' + Number(x.listid || 0) + '_0';
    p.trackCount = Number(pick(x, 'count', 'm_count', 'song_count') || 0);
    // 自己建的（type=0）算「我的」，收藏来的（type=1）归到「收藏」。
    p.mine = Number(x.type || 0) === 0;
    // /v7/get_all_list 返回的就是「我的歌单」：能出现在这里的，要么是自己建的
    // （type=0），要么是收藏来的（type=1）。所以 type=1 就等于「已收藏」，
    // 宿主正是靠这个字段把歌单放进库页的「收藏的歌单」。
    p.saved = Number(x.type || 0) === 1;
    // 默认收藏（is_def=1）和「我喜欢」（is_def=2）不能改名、不能删。
    p.fixed = Number(x.is_def || 0) > 0;
    if (!p.imageUrl && coverCache.has(p.id)) {
      p.imageUrl = coverCache.get(p.id);
      coverCache.delete(p.id);
      coverCache.set(p.id, p.imageUrl);
      touched = true;
      const set = imgSet(p.imageUrl);
      if (set) p.images = set;
    }
    return p;
  }).filter((p) => p.name);

  if (touched) {
    try { persistCovers(coverCache, cacheStoreApi()); } catch (_) { /* Optional cache. */ }
  }

  // 为封面为空且有歌的自建歌单（如「我喜欢」）并发拉取第 1 首曲目补齐封面，消除黑框占位。
  const missing = out.filter((p) => !p.imageUrl && p.trackCount > 0).slice(0, 6);
  if (missing.length) {
    await Promise.all(missing.map(async (p) => {
      try {
        const firstPage = await listTracksRaw(p.id, 0, 5);
        const tracks = await tracksFromListPage(p.id, firstPage.songs, null);
        const c = firstTrackCover(tracks);
        if (c) {
          p.imageUrl = c;
          const set = imgSet(c);
          if (set) p.images = set;
          rememberPlaylistCover(p.id, c);
        }
      } catch (e) { /* 忽略单条补封面失败，不阻塞歌单列表 */ }
    }));
  }
  return out;
}

async function specialRecommend(page, pagesize) {
  const clienttime = String(Math.floor(Date.now() / 1000));
  const r = await api('/v2/special_recommend', {
    method: 'POST',
    router: 'specialrec.service.kugou.com',
    data: {
      appid: Number(APPID),
      mid: mid(),
      clientver: Number(CLIENTVER),
      platform: 'android',
      clienttime,
      userid: Number(auth().userid) || 0,
      module_id: 1,
      page,
      pagesize,
      key: md5(APPID + SALT_LITE + CLIENTVER + clienttime),
      special_recommend: { withtag: 1, withsong: 1, sort: 1, ugc: 1, is_selected: 0, withrecommend: 1, area_code: 1, categoryid: 0 },
      req_multi: 1,
      retrun_min: 5,
      return_special_falg: 1,
    },
  });
  const data = (r.json && r.json.data) || {};
  return (data.special_list || []).map((x) => {
    const p = toPlaylist(x);
    if (x.specialid && !p.id) p.id = 'special:' + x.specialid;
    return p;
  }).filter((p) => p.id && p.name);
}

// 取流。仅保留原始音频档位（标准 128k / 极高 320k / 无损 FLAC / Hi-Res 无损），
// 过滤掉平台二次处理/音效修复档位及魔法音乐。
const QUALITY_CHAIN = {
  standard: ['128'],
  high: ['320', '128'],
  lossless: ['flac', '320', '128'],
  // 酷狗 /v5/url 的 quality 代码：high = Hi-Res，拿不到时按顺序往下回退。
  hires: ['high', 'flac', '320', '128'],
};

const KUGOU_AUDIO_TIERS = ['standard', 'high', 'lossless', 'hires'];
const KUGOU_CODE_TO_ID = {
  '128': 'standard',
  '320': 'high',
  flac: 'lossless',
  high: 'hires',
};

function qualityLabel(bitRate, ext) {
  if (/flac|ape|wav/i.test(ext || '')) return bitRate >= 1500000 ? 'hires' : 'lossless';
  if (bitRate >= 900000) return 'lossless';
  if (bitRate >= 256000) return 'high';
  return 'standard';
}

function kugouCodeToId(code, d) {
  const c = String(code || '').toLowerCase();
  if (c && Object.prototype.hasOwnProperty.call(KUGOU_CODE_TO_ID, c)) {
    return KUGOU_CODE_TO_ID[c];
  }
  const ext = String((d && (d.extName || d.extname)) || '').toLowerCase();
  const br = Number((d && (d.bitRate || d.bitrate)) || 0);
  return qualityLabel(br, ext);
}

// 从酷狗 relate_goods 单条识别它对应的插件音质 ID（忽略 Hi-Res 以上的修复/音效档与魔法音乐）。
function tierIdFromGood(g) {
  if (!g || typeof g !== 'object') return '';
  const q = String(g.quality || '').toLowerCase();
  if (q) {
    return Object.prototype.hasOwnProperty.call(KUGOU_CODE_TO_ID, q) ? KUGOU_CODE_TO_ID[q] : '';
  }
  const level = Number(g.level || 0);
  if (level === 2) return 'standard';
  if (level === 4) return 'high';
  if (level === 5) return 'lossless';
  if (level === 6) return 'hires';
  const info = g.info || {};
  const ext = String(info.extname || g.extname || '').toLowerCase();
  const br = Number(info.bitrate || g.bitrate || 0);
  if (ext === 'flac' && br >= 1000) return br >= 1500 ? 'hires' : 'lossless';
  if (br >= 300) return 'high';
  if (br >= 100) return 'standard';
  return '';
}

const TIER_HASHES = new Map();
const TIER_BITRATES = new Map();

function rememberTierHashes(baseHash, priv) {
  const h = String(baseHash || '').toLowerCase();
  if (!h || !priv || !Array.isArray(priv.relate_goods)) return null;
  const map = {};
  const brMap = {};
  for (const g of priv.relate_goods) {
    const tid = tierIdFromGood(g);
    const gh = String((g && g.hash) || '').trim().toLowerCase();
    if (!tid || !gh) continue;
    const code = tid === 'standard' ? '128' : tid === 'high' ? '320' : tid === 'lossless' ? 'flac' : 'high';
    if (!map[code]) map[code] = gh;
    const info = (g && g.info) || {};
    const kbps = Number(info.bitrate || g.bitrate || 0);
    if (kbps > 0 && !brMap[code]) brMap[code] = kbps < 10000 ? kbps * 1000 : kbps;
  }
  if (Object.keys(map).length) {
    if (TIER_HASHES.size > 500) TIER_HASHES.clear();
    TIER_HASHES.set(h, map);
    if (TIER_BITRATES.size > 500) TIER_BITRATES.clear();
    TIER_BITRATES.set(h, brMap);
    return map;
  }
  return null;
}

const MAIN_APPID = 1005;
const MAIN_CLIENTVER = '12029';
const MAIN_SALT = 'OIlwieks28dk2k092lksi2UIkp';
const MAIN_KEY_SALT = '57ae12eb6890223e355ccfcb74edf70d';

function privilegeBlocked(priv) {
  if (!priv || typeof priv !== 'object') return true;
  if (Number(priv.privilege) === 5 || Number(priv.old_hide) === 1) return true;
  const goods = Array.isArray(priv.relate_goods) ? priv.relate_goods : [];
  if (goods.length > 0 && goods.every((g) => Number(g && g.privilege) === 5)) return true;
  return false;
}

function hasPlayableAudioMeta(item) {
  if (!item || typeof item !== 'object') return false;
  const info = item.info || {};
  return Number(info.filesize || item.filesize || 0) > 0 ||
    Number(info.bitrate || item.bitrate || 0) > 0 ||
    Number(item.level || 0) > 0 ||
    String(item.quality || '').trim() !== '';
}

function mainAppAllows(priv) {
  if (!priv || typeof priv !== 'object') return false;
  if (Number(priv.status) === 1 && Number(priv.privilege) !== 5 && hasPlayableAudioMeta(priv)) {
    return true;
  }
  const goods = Array.isArray(priv.relate_goods) ? priv.relate_goods : [];
  return goods.some((g) => g && Number(g.privilege) !== 5 && hasPlayableAudioMeta(g));
}

// 酷狗概念版（appid=3116）会对部分老曲目返回 old_hide=1 / privilege=5，
// 但主版客户端（appid=1005）与老 tracker（appid=1000）仍可正常播放。
// 这里用主版 appid=1005 批量复核被概念版误拦的曲目。
async function fetchMainAppPrivileges(items, signal) {
  const result = new Map();
  const list = (items || []).filter((it) => it && it.hash);
  if (!list.length) return result;
  for (let i = 0; i < list.length; i += 100) {
    const chunk = list.slice(i, i + 100);
    const resource = chunk.map((it) => ({
      album_audio_id: 0,
      album_id: String(Number(it.albumId) || 0),
      hash: String(it.hash).toLowerCase(),
      id: 0,
      name: '',
      page_id: 0,
      type: 'audio',
    }));
    if (signal?.aborted) throw signal.reason;
    try {
      const res = await fetch('https://gateway.kugou.com/v2/get_res_privilege/lite', {
        signal,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-router': 'media.store.kugou.com',
          'User-Agent': 'Android15-1070-11083-46-0-DiscoveryDRMV2-wifi',
        },
        body: JSON.stringify({
          appid: MAIN_APPID,
          area_code: '1',
          behavior: 'play',
          clientver: '11083',
          need_hash_offset: 1,
          relate: 1,
          resource,
          support_verify: 1,
          userid: String(Number(auth().userid) || 0),
          vip: isVip() ? 1 : 0,
        }),
      });
      if (!res || res.status < 200 || res.status >= 300) continue;
      const body = JSON.parse(await res.text());
      const data = (body && body.data) || [];
      if (!Array.isArray(data)) continue;
      for (const item of data) {
        const h = String((item && item.hash) || '').toLowerCase();
        if (h) result.set(h, item);
      }
    } catch (e) {
      if (signal?.aborted) throw signal.reason;
      // A failed recheck leaves the prior availability unchanged.
    }
  }
  return result;
}

async function mainAppV5Url(hash, albumId, audioId, quality) {
  const h = String(hash || '').toLowerCase();
  if (!h) return null;
  const a = auth();
  const mid = String(a.mid || md5('kugou-main-anon'));
  const ct = String(nowSec());
  const key = md5(h + MAIN_KEY_SALT + String(MAIN_APPID) + mid + '0');
  const params = {
    album_audio_id: String(Number(audioId) || 0),
    album_id: String(Number(albumId) || 0),
    appid: String(MAIN_APPID),
    area_code: '1',
    behavior: 'play',
    cdnBackup: '1',
    clienttime: ct,
    clientver: MAIN_CLIENTVER,
    cmd: '26',
    dfid: String(a.dfid || '-'),
    hash: h,
    IsFreePart: '0',
    key,
    mid,
    module: '',
    pid: '2',
    pidversion: '3001',
    quality: String(quality || '128'),
    ssa_flag: 'is_fromtrack',
    token: '',
    userid: '0',
    version: MAIN_CLIENTVER,
  };
  const sorted = Object.keys(params).sort().map((k) => k + '=' + params[k]).join('');
  params.signature = md5(MAIN_SALT + sorted + MAIN_SALT);
  const qs = Object.keys(params).map((k) => k + '=' + encodeURIComponent(params[k])).join('&');
  try {
    const res = await fetch('https://gateway.kugou.com/v5/url?' + qs, {
      headers: { 'x-router': 'trackercdn.kugou.com' },
    });
    if (!res || res.status < 200 || res.status >= 300) return null;
    const j = JSON.parse(await res.text());
    return (j && (j.data || j)) || null;
  } catch (e) {
    return null;
  }
}

async function recheckMainAppAvailability(tracks) {
  const extMap = externalTrackMap();
  const candidates = [];
  for (const t of tracks || []) {
    if (!t) continue;
    const needsCover = !(t.album && t.album.imageUrl);
    if (!t.unavailable && !needsCover) continue;
    const p = parseId(t.id);
    const hash = p.hash.toLowerCase();
    if (!hash) continue;
    const explicitEntry = extMap[hash];
    if (explicitEntry && explicitEntry.explicit) continue;
    candidates.push({ track: t, hash, albumId: p.albumId });
  }
  if (!candidates.length) return;
  const map = await fetchMainAppPrivileges(candidates);
  for (const c of candidates) {
    const item = map.get(c.hash);
    if (!item || typeof item !== 'object') continue;
    if (mainAppAllows(item)) {
      delete c.track.unavailable;
      rememberTierHashes(c.hash, item);
    }
    const info = item.info || {};
    const trans = item.trans_param || {};
    const rawCover = String(info.image || trans.union_cover || '').trim();
    if (rawCover && !(c.track.album && c.track.album.imageUrl)) {
      if (!c.track.album || typeof c.track.album !== 'object') {
        c.track.album = { id: '', name: '', imageUrl: '' };
      }
      c.track.album.imageUrl = imgOriginal(rawCover);
      const set = imgSet(rawCover);
      if (set) c.track.album.images = set;
    }
    const albumName = String(item.albumname || '').trim();
    if (albumName && c.track.album && !c.track.album.name) {
      c.track.album.name = albumName;
    }
    const albumId = String(item.album_id || '').trim();
    if (albumId && albumId !== '0' && c.track.album && !c.track.album.id) {
      c.track.album.id = albumId;
    }
  }
}

async function fetchKugouPrivilege(hash, albumId, signal) {
  const r = await api('/v1/get_res_privilege', {
    signal,
    method: 'POST',
    router: 'media.store.kugou.com',
    data: {
      appid: Number(APPID),
      area_code: '1',
      behavior: 'play',
      clientver: String(CLIENTVER),
      need_hash_offset: 1,
      relate: 1,
      resource: [{
        album_audio_id: 0,
        album_id: String(Number(albumId) || 0),
        hash: String(hash || '').toLowerCase(),
        id: 0,
        name: '',
        page_id: 0,
        type: 'audio',
      }],
      token: auth().token || '',
      userid: Number(auth().userid) || 0,
      vip: isVip() ? 1 : 0,
    },
  });
  if (r.status === 429) throw new Error('quality HTTP 429');
  const data = (r.json && r.json.data) || [];
  let priv = Array.isArray(data) ? (data[0] || null) : data;
  if (privilegeBlocked(priv)) {
    const mainMap = await fetchMainAppPrivileges([{ hash, albumId }], signal);
    const main = mainMap.get(String(hash || '').toLowerCase());
    if (mainAppAllows(main)) {
      priv = main;
    }
  }
  rememberTierHashes(hash, priv);
  return priv;
}

// 酷狗在账号没权益/歌曲没这档时，有时还是会回一个低档 URL（而不是报错），
// 用格式、码率及已记录的各档 hash 判断是否被静默降档。
// 注意：/v5/url?quality=high 经常不返回 bitRate，且安静曲目的 24-bit FLAC
// 压缩后码率完全可能低于 1000 kbps（如 869 kbps），不能误判为无效。
function qualityLooksValid(q, d, tierMap) {
  const ext = String((d && (d.extName || d.extname)) || '').toLowerCase();
  const br = Number((d && (d.bitRate || d.bitrate)) || 0);
  const retHash = String((d && d.hash) || '').trim().toLowerCase();
  if (q === 'high') {
    if (ext && ext !== 'flac') return false;
    if (br > 0 && br < 400000) return false;
    if (tierMap && tierMap.high && retHash) {
      if (tierMap.flac && tierMap.flac !== tierMap.high && retHash === tierMap.flac) return false;
      if (tierMap['320'] && retHash === tierMap['320']) return false;
      if (tierMap['128'] && retHash === tierMap['128']) return false;
    }
    return ext === 'flac' || !ext;
  }
  if (q === 'flac') {
    if (ext && ext !== 'flac') return false;
    if (br > 0 && br < 400000) return false;
    return ext === 'flac' || br >= 400000;
  }
  if (q === '320') return !br || br >= 256000;
  return true;
}

async function songUrl(hash, albumId, audioId, quality) {
  const chain = QUALITY_CHAIN[quality] || QUALITY_CHAIN.high;
  const h = String(hash).toLowerCase();
  let lastError = '';
  let needSignIn = false;
  let needVip = false;
  // 酷狗 CDN 会按请求方 IP 所在地区做校验：签出来的地址里 ct 段是签出地
  // （如 ct440100 = 广州），来源 IP 对不上就回 404。这种失败和会员无关，
  // 报成「需要会员」会误导人，所以单独记一个标记。
  let cdnBlocked = false;
  // 另一类失败：签名正常、地址也给了，但请求根本没连上（网络抖动/代理抽风）。
  let netBroken = false;

  let tierMapLoaded = TIER_HASHES.has(h);
  const ensureTierMap = async () => {
    if (!tierMapLoaded) {
      tierMapLoaded = true;
      await fetchKugouPrivilege(h, albumId).catch(() => null);
    }
    return TIER_HASHES.get(h) || null;
  };

  // 按音质档位从高到低依次尝试：同一档位先走概念版 /v5/url（一路），失败再走
  // 老 tracker cmd=25（二路，使用该档位自己的 hash），避免一路降档前跳过二路的高码率。
  for (const q of chain) {
    // 一路：概念版 /v5/url。地址多在 fs.youthandroid*.kugou.com，只认 http。
    const r = await api('/v5/url', {
      router: 'trackercdn.kugou.com',
      keyHash: h,
      params: {
        // 带上专辑 id 反而会被降级成 128 的备份流，所以这两个固定传 0。
        album_id: 0,
        area_code: 1,
        hash: h,
        ssa_flag: 'is_fromtrack',
        version: 11430,
        page_id: 967177915,
        quality: q,
        album_audio_id: 0,
        behavior: 'play',
        pid: 411,
        cmd: 26,
        pidversion: 3001,
        IsFreePart: 0,
        // 收藏页标记：有些歌从「我喜欢」里能解锁。
        ppage_id: '356753938,823673182,967485191',
        cdnBackup: 1,
        module: '',
        clientver: 11430,
      },
    });
    const d = (r.json && (r.json.data || r.json)) || {};
    const errcode = Number(d.errcode !== undefined ? d.errcode : (r.json && r.json.errcode) || 0);
    const urls = allUrls(d);
    const knownTierMap = TIER_HASHES.get(h) || null;
    if (urls.length && !qualityLooksValid(q, d, knownTierMap)) {
      lastError = T('酷狗没有提供这个音质，已经往下一档回退');
    } else {
      let sawDenied = false;
      let sawNetErr = false;
      for (const u of urls) {
        const st = await probe(u);
        if (st === 'ok') return streamOf(u, d, q, h);
        if (st === 'denied') sawDenied = true;
        else sawNetErr = true;
      }
      if (urls.length) {
        // 全是「没连上」时是网络问题，不能算 CDN 地区拦截。
        cdnBlocked = sawDenied && !sawNetErr;
        if (sawNetErr && !sawDenied) netBroken = true;
        lastError = T('取到的播放地址打不开');
      }
      if (errcode === 20028 || errcode === 20029) needSignIn = true;
      if (Number(d.status) === 2 || Number(d.error_code) === 20018) needVip = true;
      // 不能无条件覆盖：上面刚写进去的「地址打不开」是有用信息。
      const msg = String(d.error || (r.json && r.json.error) || d.errmsg || '');
      if (msg) lastError = msg;
    }

    // 一路 b：主版 appid=1005 /v5/url（带真实 album_id 与 album_audio_id）。
    // 部分酷狗主端免费/翻唱曲在概念版 appid=3116 上会返回 status=3，但主端 appid=1005
    // 能直接拿到完整音质（含 FLAC / Hi-Res）。
    const tierMap = q !== '128' ? await ensureTierMap() : (TIER_HASHES.get(h) || null);
    const qh = (tierMap && tierMap[q]) || h;
    if (Number(d.status) === 3 || !urls.length) {
      const dm = await mainAppV5Url(qh, albumId, audioId, q);
      const mUrls = allUrls(dm);
      if (mUrls.length && qualityLooksValid(q, dm, tierMap)) {
        for (const u of mUrls) {
          const st = await probe(u);
          if (st === 'ok') return streamOf(u, dm, q, h);
          if (st === 'denied') cdnBlocked = true;
          else netBroken = true;
        }
      }
    }

    // 二路：老 tracker（pid=409 + appid=1000）。它给的是 sharefs.kugou.com，
    // 证书正常，https 可用；v5 抽风或给低码率时，用该档位自己的 hash 尝试取流。
    const bits = q === '128' ? 128000 : q === '320' ? 320000 : 0;
    const d2 = await httpJson(
      'https://trackercdn.kugou.com/i/v2/?cmd=25&hash=' + qh +
      '&key=' + md5(qh + 'kgcloudv2') +
      '&pid=409&behavior=play&appid=1000&clientver=' + CLIENTVER +
      (bits ? '&bitrate=' + bits : ''),
    );
    if (d2) {
      if (!allUrls(d2).length || qualityLooksValid(q, d2, tierMap)) {
        for (const u of allUrls(d2)) {
          if (await playable(u)) return streamOf(u, d2, q, h);
        }
      }
      if (Number(d2.status) === 2) needVip = true;
    }
  }

  // 三路：移动端 playInfo，匿名可取，只给免费曲。
  const m = await httpJson('https://m.kugou.com/app/i/getSongInfo.php?cmd=playInfo&hash=' + h.toUpperCase());
  if (m) {
    if (m.url) return streamOf(String(m.url), m);
    if (m.error && /付费|会员/.test(String(m.error))) needVip = true;
  }

  if (!loggedIn() || needSignIn) {
    throw fail(T('该曲目需要登录酷狗账号才能播放'), 'signIn');
  }
  // 地址签出来了但读不到，说明是 CDN 那边按地区拦的，跟会员无关。
  if (cdnBlocked) {
    throw fail(
      T('酷狗给了播放地址但拒绝下发（404）。这类地址会校验请求方所在地区，' +
        '通常是因为网络出口不在国内或与歌曲地区不一致，换个网络再试。'),
      'unavailable',
    );
  }
  if (netBroken) {
    throw fail(
      T('连不上酷狗的文件服务器（地址签发正常，但下载请求失败）。' +
        '多为网络波动或代理不稳，稍后再试。'),
      'unavailable',
    );
  }
  if (needVip) {
    throw fail(T('该曲目需要酷狗会员，当前账号没有播放权限'), 'unavailable');
  }
  throw fail(lastError || T('酷狗没有给出这首歌的播放地址'), 'unavailable');
}

// 取到的地址先探一下能不能读，读不了就走下一条路（酷狗 CDN 会抽风给死链）。
// 探测结果分三种：ok 能用、denied 连上了但被拒、neterr 根本没连上。
// 「被拒」是 CDN 侧的地区校验，重试没用；「没连上」多半是网络抖动，重试一次常常就好。
async function probe(url) {
  for (let i = 0; i < 2; i++) {
    try {
      const res = await fetch(url, { headers: { Range: 'bytes=0-1' } });
      if (res.status === 200 || res.status === 206) return 'ok';
      return 'denied';
    } catch (e) {
      if (i === 0) await sleep(200);
    }
  }
  return 'neterr';
}

async function playable(url) {
  return (await probe(url)) === 'ok';
}

function firstUrl(u) {
  if (Array.isArray(u)) return String(u[0] || '');
  return u ? String(u) : '';
}

// 酷狗一次会给主地址加几个备份地址，主机和 ct 段可能不一样，
// 挨个试比只试第一个成功率明显高。
function allUrls(d) {
  const out = [];
  const push = (u) => {
    if (Array.isArray(u)) {
      for (const x of u) push(x);
      return;
    }
    const s = u ? String(u) : '';
    if (s && out.indexOf(s) < 0) out.push(s);
  };
  if (!d) return out;
  push(d.url);
  push(d.backupUrl);
  push(d.backup_url);
  return out;
}

// 把取流结果拼成宿主认识的 AudioStream。
function streamOf(url, d, matchedCode, baseHash) {
  const ext = String((d && (d.extName || d.extname)) || 'mp3').toLowerCase();
  const size = Number((d && (d.fileSize || d.filesize)) || 0);
  let bitRate = Number((d && (d.bitRate || d.bitrate)) || 0);
  if (!bitRate && baseHash && matchedCode) {
    const brMap = TIER_BITRATES.get(String(baseHash).toLowerCase());
    if (brMap && brMap[matchedCode]) bitRate = brMap[matchedCode];
  }
  if (!bitRate && size > 0) {
    const durMs = Number((d && (d.timeLength || d.timelen)) || 0);
    const durSec = durMs > 1000 ? durMs / 1000 : durMs;
    if (durSec > 0) bitRate = Math.round((size * 8) / durSec);
  }
  return {
    // 酷狗 CDN 只认 http：换成 https 会 403，且 fs.youthandroid* 的证书是错的。
    url: String(url),
    type: ext,
    quality: kugouCodeToId(matchedCode, d),
    bitRate,
    size,
    headers: {},
  };
}
// 歌词接口不走签名，直接 GET。
async function httpJson(url) {
  // 这里的几个地址都是「备用路」，连不上就直接当没有，不要让它把
  // 主路已经攒好的错误信息盖掉（否则用户只会看到一句 fetch failed）。
  try {
    const res = await fetch(url, { headers: { 'User-Agent': 'Mozilla/5.0' } });
    const text = await res.text();
    try { return JSON.parse(text); } catch (e) { return null; }
  } catch (e) {
    return null;
  }
}

function b64ToText(b64) {
  const bin = atob(String(b64).replace(/\s+/g, ''));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

// LRC → 逐行（含结束时间）。一行里可能有多个时间戳。
function lrcRows(text) {
  const rows = [];
  const stamp = /\[(\d{1,3}):(\d{1,2})(?:[.:](\d{1,3}))?\]/g;
  for (const rawLine of String(text).split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const times = [];
    let m;
    stamp.lastIndex = 0;
    while ((m = stamp.exec(line))) {
      const min = Number(m[1]);
      const sec = Number(m[2]);
      const frac = m[3] ? Number(m[3].padEnd(3, '0')) : 0;
      times.push(min * 60000 + sec * 1000 + frac);
    }
    if (!times.length) continue;
    const content = line.replace(stamp, '').trim();
    for (const t of times) rows.push({ start: t, text: content });
  }
  return rows;
}

// The language table is positional, including pauses. Reject the entire
// column when the original rows cannot be paired without guessing.
function languageColumn(text, rows) {
  const tag = /^\[language:([^\]\r\n]+)\]/im.exec(text);
  if (!tag || tag[1].length > 256 * 1024) return;
  try {
    const { content } = JSON.parse(b64ToText(tag[1]));
    if (!Array.isArray(content)) return;
    const columns = content.filter(c => c && c.type === 1);
    if (columns.length !== 1) return;
    const data = columns[0].lyricContent;
    if (!Array.isArray(data) || data.length !== rows.length) return;
    const values = [];
    for (const parts of data) {
      if (!Array.isArray(parts) || parts.some(v => typeof v !== 'string')) return;
      const value = parts.join('').trim();
      if (value && !rows[values.length].text) return;
      values.push(value);
    }
    return values;
  } catch (_) { return; }
}

function parseLrc(text, translation) {
  const rows = lrcRows(text);
  const column = languageColumn(text, rows);
  if (column) rows.forEach((row, i) => { if (column[i]) row.translation = column[i]; });
  const timed = new Map();
  if (typeof translation === 'string' && translation.length <= 256 * 1024) {
    for (const row of lrcRows(translation)) {
      timed.set(row.start, timed.has(row.start) ? '' : row.text);
    }
  }
  rows.sort((a, b) => a.start - b.start);
  const lines = [];
  for (let i = 0; i < rows.length;) {
    const row = rows[i];
    let j = i + 1;
    while (j < rows.length && rows[j].start === row.start) j++;
    if (j === i + 1 && row.text && !row.translation && timed.get(row.start)) {
      row.translation = timed.get(row.start);
    }
    // Avoid treating simultaneous singers or romanization as translations.
    const other = rows[i + 1];
    if (!column && j === i + 2 && /[ぁ-ヿ가-힣]|^[a-zA-Z ]{4,}$/.test(row.text) &&
        /[一-鿿]/.test(other.text) && !/[ぁ-ヿ가-힣]/.test(other.text)) {
      row.translation = other.text;
      lines.push(row);
    } else {
      for (let k = i; k < j; k++) lines.push(rows[k]);
    }
    i = j;
  }
  for (let i = 0; i < lines.length; i++) {
    lines[i].end = i + 1 < lines.length ? lines[i + 1].start : lines[i].start + 4000;
    lines[i].words = [];
  }
  return lines;
}

// ── 每日会员签到 ──────────────────────────────────────────
// 酷狗概念版的签到其实是两件事：先领「每日畅听 VIP」，再领「升级概念版奖励」。
// MoeKoe 里那两条 /youth/day/vip 只是它本地 express 服务起的别名，真实接口是
// /youth/v1/recharge/receive_vip_listen_song 与 /youth/v1/listen_song/upgrade_vip_reward。
const CHECKIN_GAP = 15 * 60 * 1000;
const CHECKIN_KEY = 'checkin';

function pad2(n) {
  return (n < 10 ? '0' : '') + String(n);
}

// 用接口回的 server_time（秒）算「今天」，免得本机时区把日期算错。
function dayOf(sec) {
  const n = Number(sec || 0);
  if (!n) {
    const d = new Date();
    return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate());
  }
  const d = new Date((n + 8 * 3600) * 1000);
  return d.getUTCFullYear() + '-' + pad2(d.getUTCMonth() + 1) + '-' + pad2(d.getUTCDate());
}

// 本月签到记录：data.list[] 每项 { day, receive_vip, vip_type }。
async function monthRecord() {
  const r = await api('/youth/v1/activity/get_month_vip_record', { params: { latest_limit: 100 } });
  const j = r.json || {};
  if (Number(j.error_code || 0) === 20002) throw fail(T('请先登录酷狗账号'), 'signIn');
  return j.data || {};
}

// 概念版会员状态：顶层 is_vip / vip_end_time 是过期的旧字段，要看 busi_vip[] 里
// busi_type=concept 且 product_type=svip 那条。
async function unionVip() {
  const r = await api('/v1/get_union_vip', {
    base: 'https://kugouvip.kugou.com',
    params: { busi_type: 'concept', opt_product_types: 'dvip,qvip', product_type: 'svip' },
  });
  const d = (r.json && r.json.data) || {};
  const list = Array.isArray(d.busi_vip) ? d.busi_vip : [];
  let item = list.filter((x) => x && x.busi_type === 'concept' && x.product_type === 'svip')[0];
  if (!item) item = list.filter((x) => x && x.product_type === 'svip')[0];
  if (!item) return { vip: false, end: '' };
  return { vip: Number(item.is_vip || 0) === 1, end: String(item.vip_end_time || '') };
}

// 领今天的每日 VIP。131001 = 今天已经领过。
async function receiveDaily(day) {
  const r = await api('/youth/v1/recharge/receive_vip_listen_song', {
    method: 'POST',
    params: { source_id: 90139, receive_day: day },
  });
  const j = r.json || {};
  return { ok: Number(j.status || 0) === 1, code: Number(j.error_code || 0), msg: String(j.error_msg || '') };
}

// 领升级概念版的奖励。297002 = 今天已经领过。
async function receiveUpgrade() {
  const r = await api('/youth/v1/listen_song/upgrade_vip_reward', {
    method: 'POST',
    params: { kugouid: Number(auth().userid) || 0, ad_type: 1 },
  });
  const j = r.json || {};
  return { ok: Number(j.status || 0) === 1, code: Number(j.error_code || 0), msg: String(j.error_msg || '') };
}

let checkinCache = Object.assign({ at: 0, day: '', signed: false, days: 0, vip: false, end: '', claimed: false }, load(CHECKIN_KEY, {}) || {});
let checkinBusy = null;

function isVip() {
  return Boolean(loggedIn() && checkinCache && checkinCache.vip);
}

/**
 * 查一次签到状态，没签就签。
 * force=false 时命中 15 分钟缓存，定时器和各页面共用一份结果。
 */
async function runCheckin(force) {
  if (!loggedIn()) return null;
  if (!force && checkinCache.at && Date.now() - checkinCache.at < CHECKIN_GAP) return checkinCache;
  if (checkinBusy) return checkinBusy;
  checkinBusy = (async () => {
    const rec = await monthRecord();
    const day = dayOf(rec.server_time);
    const month = String(rec.month || day.slice(0, 7));
    const list = Array.isArray(rec.list) ? rec.list : [];
    const days = list.filter((x) => x && String(x.day || '').slice(0, 7) === month).length;
    const today = list.filter((x) => x && String(x.day || '') === day).length > 0;
    let signed = today;
    let claimed = false;
    if (!signed) {
      const a = await receiveDaily(day);
      // 131001 是「今天已经领过」（比如在手机 App 上签的），照样算已签到。
      signed = a.ok || a.code === 131001;
      if (a.ok) {
        claimed = true;
        await sleep(500);
        await receiveUpgrade().catch(() => {});
      }
    }
    const v = await unionVip().catch(() => ({ vip: false, end: '' }));
    checkinCache = {
      at: Date.now(),
      day,
      signed,
      days: claimed ? days + 1 : days,
      vip: v.vip,
      end: v.end,
      claimed,
    };
    try { save(CHECKIN_KEY, checkinCache); } catch (e) { /* 存不下不影响签到 */ }
    if (claimed) console.log('kugou-lite: 已领取 ' + day + ' 的每日会员');
    return checkinCache;
  })();
  try {
    return await checkinBusy;
  } catch (e) {
    throw e;
  } finally {
    checkinBusy = null;
  }
}

function autoCheckinOn() {
  try { return String(host.setting('autoCheckin')) === 'true'; } catch (e) { return true; }
}

// 应用启动后补一次，之后每 15 分钟查一次。插件只在应用运行时活着，关掉应用就停。
setTimeout(() => {
  if (!autoCheckinOn()) return;
  runCheckin(true).catch((e) => console.error('kugou-lite checkin: ' + ((e && e.message) || e)));
}, 8 * 1000);
setInterval(() => {
  if (!autoCheckinOn()) return;
  // 这里是真查，不吃 15 分钟缓存，跨零点后能立刻发现「今天还没签」。
  runCheckin(true).catch((e) => console.error('kugou-lite checkin: ' + ((e && e.message) || e)));
}, CHECKIN_GAP);

// ── 插件接口 ──────────────────────────────────────────────
function likedGid() {
  return 'collection_3_' + auth().userid + '_2_0';
}

export async function account() {
  const a = auth();
  if (!a.token) return null;
  let name = String(load('nickname', ''));
  let avatar = String(load('avatar', ''));
  if (!name) {
    try {
      const info = await listInfo(likedGid());
      name = String(info.list_create_username || '');
      avatar = img(info.create_user_pic, 240);
      if (name) { save('nickname', name); save('avatar', avatar); }
    } catch (e) { /* 拿不到昵称不影响播放 */ }
  }
  return { id: a.userid, name: name || T('酷狗用户'), imageUrl: avatar };
}

const WX_LITE_APPID = 'wx72b795aca60ad321';
const WX_LITE_SECRET = '33e486041e5e25729a4e3d2da7502f9a';
const LITE_T1_KEY = '5e4ef500e9597fe004bd09a46d8add98';
const LITE_T1_IV = '04bd09a46d8add98';
const LITE_T2_KEY = 'fd14b35e3f81af3817a20ae7adae7020';
const LITE_T2_IV = '17a20ae7adae7020';

function deviceGuid() {
  let v = load('guid', '');
  if (!v) { v = md5(uuid()); save('guid', v); }
  return v;
}

function deviceMac() {
  let v = load('mac', '');
  if (!v) {
    const parts = [];
    for (let i = 0; i < 6; i++) parts.push(Math.floor(Math.random() * 256).toString(16).padStart(2, '0').toUpperCase());
    v = parts.join(':');
    save('mac', v);
  }
  return v;
}

function deviceDev() {
  let v = load('dev', '');
  if (!v) { v = randStr(10); save('dev', v); }
  return v;
}

function kugouLiteT1T2(nowMs) {
  const enc = (text, key, iv) => (typeof host !== 'undefined' && host.crypto && typeof host.crypto.aesCbcEncrypt === 'function')
    ? host.crypto.aesCbcEncrypt(key, iv, text)
    : bytesToHex(cbcEncrypt(key, iv, utf8Bytes(text)));
  const t1 = enc('|' + nowMs, LITE_T1_KEY, LITE_T1_IV);
  const t2 = enc(deviceGuid() + '|0f607264fc6318a92b9e13c65db7cd3c|' + deviceMac() + '|' + deviceDev() + '|' + nowMs, LITE_T2_KEY, LITE_T2_IV);
  return { t1, t2 };
}

function extractKugouLoginResult(body, aesTempKey) {
  if (!body || Number(body.status) !== 1) {
    const msg = String(body?.data || body?.errmsg || body?.error || body?.msg || '').trim();
    return { ok: false, error: msg || T('酷狗登录失败，请重试') };
  }
  const d = (body.data && typeof body.data === 'object') ? { ...body.data } : {};
  if (d.secu_params && aesTempKey) {
    try {
      const dec = aesHexDecrypt(d.secu_params, aesTempKey);
      if (dec && typeof dec === 'object') Object.assign(d, dec);
      else if (typeof dec === 'string' && dec) d.token = dec;
    } catch (e) { /* 忽略解密失败，下面统一校验 token */ }
  }
  if (!d.token || !d.userid) {
    return { ok: false, error: T('酷狗未返回有效登录凭据，请改用酷狗 App 扫码登录') };
  }
  return { ok: true, token: String(d.token), userid: String(d.userid) };
}

async function finishKugouAuth(token, userid) {
  setAuth(token, userid);
  try {
    const info = await listInfo('collection_3_' + userid + '_2_0');
    if (info.list_create_username) {
      save('nickname', String(info.list_create_username));
      save('avatar', img(info.create_user_pic, 240));
    }
  } catch (e) { /* 昵称稍后再补 */ }
  return await account();
}

export async function signIn() {
  const interactive = typeof host !== 'undefined' && typeof host.signInWait === 'function';
  const tabs = interactive ? [
    { id: 'qr', label: T('酷狗扫码') },
    { id: 'wx', label: T('微信扫码') },
    { id: 'sms', label: T('验证码') },
    { id: 'password', label: T('密码') },
  ] : undefined;

  let activeTab = 'qr';
  let smsCooldownUntil = 0;
  const deadline = Date.now() + 9 * 60 * 1000;

  function prompt(spec = {}) {
    if (!interactive) {
      host.signInPrompt({ qr: spec.qr || '', text: spec.text || '' });
      return;
    }
    host.signInPrompt({ tabs, activeTab, ...spec });
  }

  async function waitNext(ms = 0) {
    if (!interactive) {
      await sleep(ms || 2000);
      return null;
    }
    return await host.signInWait(ms);
  }

  function smsPrompt({ text = '', error = '', busy = false } = {}) {
    prompt({
      text: text || T('使用酷狗绑定手机号和短信验证码登录'),
      error,
      busy,
      submitText: T('登录'),
      fields: [
        { key: 'mobile', label: T('手机号'), placeholder: T('请输入 11 位手机号') },
        {
          key: 'code',
          label: T('验证码'),
          placeholder: T('请输入短信验证码'),
          action: { id: 'sendCode', label: T('获取验证码'), cooldownUntil: smsCooldownUntil },
        },
      ],
    });
  }

  function passwordPrompt({ text = '', error = '', busy = false } = {}) {
    prompt({
      text: text || T('使用酷狗账号 / 手机号和密码登录'),
      error,
      busy,
      submitText: T('登录'),
      fields: [
        { key: 'username', label: T('账号 / 手机号'), placeholder: T('请输入酷狗账号或手机号') },
        { key: 'password', label: T('密码'), placeholder: T('请输入登录密码'), type: 'password' },
      ],
    });
  }

  try {
    while (Date.now() < deadline) {
      if (activeTab === 'qr') {
        prompt({ text: T('正在获取酷狗登录二维码…') });
        const qr = await api('/v2/qrcode', {
          base: 'https://login-user.kugou.com',
          web: true,
          params: {
            appid: 1001,
            type: 1,
            plat: 4,
            qrcode_txt: QR_LANDING + '?appid=' + APPID + '&',
            srcappid: SRCAPPID,
          },
          headers: { 'User-Agent': 'Mozilla/5.0' },
        });
        const key = ((qr.json && qr.json.data) || {}).qrcode;
        if (!key) {
          if (!interactive) throw fail(T('酷狗没有返回二维码，请稍后再试'));
          prompt({ error: T('酷狗没有返回二维码，请稍后再试') });
          const ev = await waitNext(0);
          if (!ev || ev.type === 'cancel') throw fail(T('登录已取消'), 'signIn');
          if (ev.type === 'tab' && ev.id) activeTab = ev.id;
          continue;
        }
        const dev = deviceDev();
        const qrText = QR_LANDING + '?qrcode=' + key;
        prompt({ qr: qrText, text: T('用酷狗 App 扫码登录') });

        let scanned = false;
        let switched = false;
        while (Date.now() < deadline) {
          const ev = await waitNext(2000);
          if (ev) {
            if (ev.type === 'cancel') throw fail(T('登录已取消'), 'signIn');
            if (ev.type === 'tab' && ev.id && ev.id !== activeTab) {
              activeTab = ev.id;
              switched = true;
              break;
            }
            continue;
          }
          const r = await api('/v2/get_userinfo_qrcode', {
            base: 'https://login-user.kugou.com',
            web: true,
            params: { plat: 4, appid: Number(APPID), srcappid: SRCAPPID, qrcode: key, dev },
            headers: { 'User-Agent': 'Mozilla/5.0' },
          });
          const d = (r.json && r.json.data) || {};
          const status = Number(d.status || 0);
          if (status === 4 && d.token) {
            return await finishKugouAuth(d.token, d.userid);
          }
          if (status === 2 && !scanned) {
            scanned = true;
            prompt({ qr: qrText, text: T('已扫码，请在手机上确认') });
          }
          if (status === 0) {
            if (!interactive) throw fail(T('二维码已过期，请重新登录'), 'signIn');
            prompt({ text: T('二维码已过期，正在刷新…') });
            break;
          }
        }
        if (switched) continue;
        continue;
      }

      if (activeTab === 'wx') {
        prompt({ text: T('正在获取微信登录二维码…') });
        let wxUuid = '';
        try {
          const tokRes = await fetch('https://api.weixin.qq.com/cgi-bin/token?' + qs({
            appid: WX_LITE_APPID, secret: WX_LITE_SECRET, grant_type: 'client_credential',
          }));
          const tokJson = await tokRes.json();
          if (!tokJson?.access_token) throw new Error(tokJson?.errmsg || T('获取微信登录凭证失败'));
          const tkRes = await fetch('https://api.weixin.qq.com/cgi-bin/ticket/getticket?' + qs({
            access_token: tokJson.access_token, type: 2,
          }));
          const tkJson = await tkRes.json();
          if (Number(tkJson?.errcode) !== 0 || !tkJson?.ticket) throw new Error(tkJson?.errmsg || T('获取微信登录票据失败'));
          const timestamp = Date.now();
          const noncestr = md5(randStr(16));
          const signature = sha1Hex('appid=' + WX_LITE_APPID + '&noncestr=' + noncestr + '&sdk_ticket=' + tkJson.ticket + '&timestamp=' + timestamp);
          const connRes = await fetch('https://open.weixin.qq.com/connect/sdk/qrconnect?' + qs({
            appid: WX_LITE_APPID, noncestr, timestamp, scope: 'snsapi_userinfo', signature,
          }));
          const connJson = await connRes.json();
          if (Number(connJson?.errcode) !== 0 || !connJson?.uuid) throw new Error(connJson?.errmsg || T('生成微信二维码失败'));
          wxUuid = String(connJson.uuid);
        } catch (e) {
          prompt({ error: String(e?.message || e) });
          const ev = await waitNext(0);
          if (!ev || ev.type === 'cancel') throw fail(T('登录已取消'), 'signIn');
          if (ev.type === 'tab' && ev.id) activeTab = ev.id;
          continue;
        }
        const qrUrl = 'https://open.weixin.qq.com/connect/confirm?uuid=' + encodeURIComponent(wxUuid);
        prompt({ qr: qrUrl, text: T('请用微信扫码并在手机上确认登录酷狗') });
        let switched = false;
        let wxCode = '';
        while (Date.now() < deadline) {
          const ev = await waitNext(500);
          if (ev) {
            if (ev.type === 'cancel') throw fail(T('登录已取消'), 'signIn');
            if (ev.type === 'tab' && ev.id && ev.id !== activeTab) { activeTab = ev.id; switched = true; break; }
            continue;
          }
          let chk = null;
          try {
            const r = await fetch('https://long.open.weixin.qq.com/connect/l/qrconnect?f=json&uuid=' + encodeURIComponent(wxUuid), {
              signal: AbortSignal.timeout(12000),
            });
            chk = await r.json();
          } catch (e) { continue; }
          const code = Number(chk?.wx_errcode || 0);
          if (code === 404) {
            prompt({ qr: qrUrl, text: T('已扫码，请在微信中确认授权') });
          } else if (code === 405 && chk?.wx_code) {
            wxCode = String(chk.wx_code);
            break;
          } else if (code === 402) {
            prompt({ text: T('二维码已过期，正在刷新…') });
            break;
          } else if (code === 403) {
            prompt({ error: T('已在微信中取消登录，请切换方式或重试') });
            const ev2 = await waitNext(0);
            if (!ev2 || ev2.type === 'cancel') throw fail(T('登录已取消'), 'signIn');
            if (ev2.type === 'tab' && ev2.id) { activeTab = ev2.id; switched = true; }
            break;
          }
        }
        if (switched || !wxCode) continue;

        prompt({ text: T('微信授权成功，正在登录酷狗…') });
        try {
          const oaRes = await fetch('https://api.weixin.qq.com/sns/oauth2/access_token?' + qs({
            secret: WX_LITE_SECRET, appid: WX_LITE_APPID, code: wxCode, grant_type: 'authorization_code',
          }), { method: 'POST' });
          const oa = await oaRes.json();
          if (!oa?.access_token || !oa?.openid) throw new Error(oa?.errmsg || T('微信授权换取令牌失败'));
          const dateNow = Date.now();
          const enc = aesHexKey(JSON.stringify({ access_token: oa.access_token }));
          const pk = rsaNoPadHex(JSON.stringify({ clienttime_ms: dateNow, key: enc.key }));
          const { t1, t2 } = kugouLiteT1T2(dateNow);
          const loginRes = await api('/v6/login_by_openplat', {
            method: 'POST',
            router: 'login.user.kugou.com',
            data: {
              dev: deviceDev(),
              force_login: 1,
              partnerid: 36,
              clienttime_ms: dateNow,
              t1,
              t2,
              t3: 'MCwwLDAsMCwwLDAsMCwwLDA=',
              openid: oa.openid,
              params: enc.hex,
              pk,
            },
          });
          const parsed = extractKugouLoginResult(loginRes.json, enc.key);
          if (!parsed.ok) {
            prompt({ error: parsed.error });
            const ev2 = await waitNext(0);
            if (!ev2 || ev2.type === 'cancel') throw fail(T('登录已取消'), 'signIn');
            if (ev2.type === 'tab' && ev2.id) activeTab = ev2.id;
            continue;
          }
          return await finishKugouAuth(parsed.token, parsed.userid);
        } catch (e) {
          prompt({ error: String(e?.message || e) });
          const ev2 = await waitNext(0);
          if (!ev2 || ev2.type === 'cancel') throw fail(T('登录已取消'), 'signIn');
          if (ev2.type === 'tab' && ev2.id) activeTab = ev2.id;
          continue;
        }
      }

      if (activeTab === 'sms') {
        smsPrompt();
        while (Date.now() < deadline && activeTab === 'sms') {
          const ev = await waitNext(0);
          if (!ev || ev.type === 'cancel') throw fail(T('登录已取消'), 'signIn');
          if (ev.type === 'tab' && ev.id) { activeTab = ev.id; break; }
          const vals = ev.values || {};
          const mobile = String(vals.mobile || '').trim().replace(/[\s-]+/g, '');
          if (ev.type === 'action' && ev.id === 'sendCode') {
            if (!/^\d{6,15}$/.test(mobile)) {
              smsPrompt({ error: T('请输入正确的手机号') });
              continue;
            }
            smsPrompt({ busy: true, text: T('正在发送短信验证码…') });
            try {
              const res = await api('/v7/send_mobile_code', {
                base: 'https://login.user.kugou.com',
                method: 'POST',
                data: { businessid: 5, mobile, plat: 3 },
              });
              if (res.json && Number(res.json.status) === 1) {
                smsCooldownUntil = Date.now() + 60000;
                smsPrompt({ text: T('验证码已发送，请查收短信') });
              } else {
                const msg = String(res.json?.data || res.json?.errmsg || res.json?.error || '').trim();
                smsPrompt({ error: msg || T('短信验证码发送失败，请稍后重试') });
              }
            } catch (e) {
              smsPrompt({ error: String(e?.message || e) });
            }
            continue;
          }
          if (ev.type === 'submit') {
            const code = String(vals.code || '').trim();
            if (!/^\d{6,15}$/.test(mobile)) { smsPrompt({ error: T('请输入正确的手机号') }); continue; }
            if (!code) { smsPrompt({ error: T('请输入短信验证码') }); continue; }
            smsPrompt({ busy: true });
            try {
              const dateTime = Date.now();
              const enc = aesHexKey(JSON.stringify({ mobile, code }));
              const maskedMobile = mobile.length >= 11 ? (mobile.slice(0, 2) + '*****' + mobile.slice(10, 11)) : mobile;
              const { t1, t2 } = kugouLiteT1T2(dateTime);
              const pk = rsaNoPadHex(JSON.stringify({ clienttime_ms: dateTime, key: enc.key }));
              const res = await api('/v7/login_by_verifycode', {
                base: 'https://loginserviceretry.kugou.com',
                method: 'POST',
                headers: {
                  'support-calm': '1',
                  'User-Agent': 'Android16-1070-11440-130-0-LOGIN-wifi',
                },
                data: {
                  plat: 1,
                  support_multi: 1,
                  t1,
                  t2,
                  clienttime_ms: dateTime,
                  mobile: maskedMobile,
                  key: md5(APPID + SALT_LITE + CLIENTVER + dateTime),
                  pk,
                  params: enc.hex,
                  dfid: dfid(),
                  dev: deviceDev(),
                  gitversion: '5f0b7c4',
                },
              });
              const parsed = extractKugouLoginResult(res.json, enc.key);
              if (!parsed.ok) {
                smsPrompt({ error: parsed.error });
                continue;
              }
              return await finishKugouAuth(parsed.token, parsed.userid);
            } catch (e) {
              smsPrompt({ error: String(e?.message || e) });
            }
          }
        }
        continue;
      }

      if (activeTab === 'password') {
        passwordPrompt();
        while (Date.now() < deadline && activeTab === 'password') {
          const ev = await waitNext(0);
          if (!ev || ev.type === 'cancel') throw fail(T('登录已取消'), 'signIn');
          if (ev.type === 'tab' && ev.id) { activeTab = ev.id; break; }
          if (ev.type === 'submit') {
            const vals = ev.values || {};
            const username = String(vals.username || '').trim();
            const password = String(vals.password || '');
            if (!username) { passwordPrompt({ error: T('请输入酷狗账号或手机号') }); continue; }
            if (!password) { passwordPrompt({ error: T('请输入登录密码') }); continue; }
            passwordPrompt({ busy: true });
            try {
              const dateNow = Date.now();
              const enc = aesHexKey(JSON.stringify({ pwd: password, code: '', clienttime_ms: dateNow }));
              const pk = rsaNoPadHex(JSON.stringify({ clienttime_ms: dateNow, key: enc.key }));
              const { t1, t2 } = kugouLiteT1T2(dateNow);
              const res = await api('/v9/login_by_pwd', {
                method: 'POST',
                router: 'login.user.kugou.com',
                data: {
                  plat: 1,
                  support_multi: 1,
                  clienttime_ms: dateNow,
                  t1,
                  t2,
                  t3: 'MCwwLDAsMCwwLDAsMCwwLDA=',
                  dev: deviceDev(),
                  username,
                  params: enc.hex,
                  pk,
                },
              });
              const parsed = extractKugouLoginResult(res.json, enc.key);
              if (!parsed.ok) {
                passwordPrompt({ error: parsed.error });
                continue;
              }
              return await finishKugouAuth(parsed.token, parsed.userid);
            } catch (e) {
              passwordPrompt({ error: String(e?.message || e) });
            }
          }
        }
        continue;
      }

      activeTab = 'qr';
    }
    throw fail(T('登录超时，请重试'), 'signIn');
  } finally {
    if (interactive) host.signInPrompt();
  }
}

export async function signOut() {
  dailySongsCache = { key: '', at: 0, value: null };
  clearAuth();
}

export async function profile() {
  if (!loggedIn()) throw fail(T('请先登录酷狗账号'), 'signIn');
  const info = await listInfo(likedGid()).catch(() => ({}));
  const lists = await myPlaylists().catch(() => []);
  const liked = toPlaylist(Object.assign({}, info, { is_mine: 1 }));
  // 签到状态顺手刷一次（15 分钟内直接用缓存），失败不影响资料页。
  const ck = await runCheckin(false).catch(() => null);
  const facts = [];
  if (ck) {
    facts.push({ label: T('本月签到'), value: String(ck.days) + ' ' + T('天') });
    facts.push({ label: T('今日签到'), value: ck.signed ? T('已签到') : T('未签到') });
    if (ck.vip && ck.end) facts.push({ label: T('概念版会员'), value: ck.end.slice(0, 10) + ' ' + T('到期') });
  }
  return {
    name: String(info.list_create_username || load('nickname', '') || T('酷狗用户')),
    imageUrl: img(info.create_user_pic, 240),
    signature: String(info.intro || ''),
    badges: ck && ck.vip ? [T('概念版会员')] : [],
    facts,
    stats: [
      { title: T('歌单'), value: String(lists.length) },
      { title: T('我喜欢'), value: String(liked.trackCount || 0) },
    ],
    playlists: lists,
  };
}

export async function home() {
  const sections = [];

  if (loggedIn()) {
    try {
      const daily = await dailySongs();
      if (daily.tracks.length) {
        sections.push({
          title: T('每日推荐'),
          style: 'modes',
          modes: [{
            title: T('每日推荐'),
            subtitle: T('按你的口味挑的'),
            note: T('每天更新'),
            playlist: dailyPlaylistId(),
            imageUrl: daily.cover,
            tracks: daily.tracks,
          }],
        });
      }
    } catch (e) { /* 没登录或接口抽风时跳过 */ }
  }

  try {
    const ranks = (await rankList()).slice(0, 4);
    const withSongs = await Promise.all(ranks.map(async (r) => {
      const item = {
        id: 'rank:' + r.id,
        name: r.name,
        imageUrl: r.imageUrl,
        plays: r.plays,
        trackCount: r.trackCount,
        tracks: [],
      };
      try {
        const s = await rankSongs(r.id, 1, 3);
        item.tracks = s.songs;
        item.trackCount = item.trackCount || s.total;
      } catch (e) { /* 某个榜单取不到就只显示卡片 */ }
      return item;
    }));
    if (withSongs.length) sections.push({ title: T('排行榜'), style: 'charts', playlists: withSongs, morePage: 'rank' });
  } catch (e) { /* 忽略 */ }

  try {
    const playlists = await specialRecommend(1, 18);
    if (playlists.length) sections.push({ title: T('推荐歌单'), style: 'grid', playlists, morePage: 'playlist' });
  } catch (e) { /* 忽略 */ }

  return {
    title: T('酷狗音乐'),
    subtitle: loggedIn() ? '' : T('用酷狗 App 扫码登录后可以听每日推荐和「我喜欢」'),
    sections,
  };
}

export async function browse({ page }) {
  const p = String(page || '');
  if (p === 'daily') {
    if (!loggedIn()) throw fail(T('请先登录酷狗账号'), 'signIn');
    const daily = await dailySongs();
    return {
      title: T('每日推荐'),
      subtitle: T('每天更新'),
      imageUrl: daily.cover,
      sections: [{ title: '', style: 'songs', tracks: daily.tracks }],
    };
  }
  if (p === 'playlist') {
    const playlists = await specialRecommend(1, 30);
    return { title: T('推荐歌单'), sections: [{ title: '', style: 'grid', playlists }] };
  }
  if (p === 'rank' || p === 'charts') {
    const ranks = await rankList();
    return {
      title: T('排行榜'),
      sections: [{
        title: T('排行榜'),
        style: 'grid',
        playlists: ranks.map((r) => ({
          id: 'rank:' + r.id,
          name: r.name,
          imageUrl: r.imageUrl,
          plays: r.plays,
          trackCount: r.trackCount,
        })),
      }],
    };
  }
  // 默认回首页内容，免得点错页面时白屏。
  return await home();
}

export async function search({ query, kind, offset, matching = false, deadline, signal }) {
  const q = String(query || '').trim();
  const off = Number(offset || 0);
  const page = Math.floor(off / PAGE) + 1;
  if (!q) return { tracks: [], more: false };
  if (kind === 'albums') {
    const r = await searchAlbums(q, page, PAGE, deadline, signal);
    const albums = r.lists.map(toAlbum).filter((a) => a.id && a.name);
    return { albums, more: off + albums.length < r.total || albums.length >= PAGE };
  }
  if (kind === 'artists') {
    const r = await searchArtists(q, page, PAGE);
    const artists = r.lists.map(toArtist).filter((a) => a.id && a.name);
    return { artists, more: off + artists.length < r.total || artists.length >= PAGE };
  }
  if (kind === 'playlists') {
    const r = await searchPlaylists(q, page, PAGE);
    const playlists = r.lists.map(toPlaylist).filter((p) => p.id && p.name);
    return { playlists, more: off + playlists.length < r.total || playlists.length >= PAGE };
  }
  const r = await searchSongs(q, page, PAGE, deadline, signal);
  const tracks = toTracks(r.lists);
  if (!matching && tracks.some((t) => t && t.unavailable)) {
    await recheckMainAppAvailability(tracks);
  }
  return { tracks, nextOffset: page * PAGE, more: r.total ? page * PAGE < r.total : r.lists.length >= PAGE };
}

export async function suggest({ query }) {
  const q = String(query || '').trim();
  if (!q) return [];
  const r = await api('/v2/getSearchTip', {
    router: 'searchtip.kugou.com',
    params: { keyword: q, AlbumTipCount: 10, CorrectTipCount: 10, MVTipCount: 10, MusicTipCount: 10, radiotip: 1 },
  });
  const out = [];
  for (const block of (r.json && r.json.data) || []) {
    for (const item of block.RecordDatas || []) {
      const w = String(item.HintInfo || '').trim();
      if (w && out.indexOf(w) < 0) out.push(w);
    }
  }
  return out.slice(0, 10);
}

export async function hotSearches() {
  const r = await api('/api/v3/search/hot_tab', { router: 'msearch.kugou.com', params: { navid: 1, plat: 2 } });
  const list = ((r.json && r.json.data) || {}).list || [];
  const out = [];
  for (const tab of list) {
    for (const k of tab.keywords || []) {
      const w = String(k.keyword || '').trim();
      if (w && !out.some((x) => x.word === w)) out.push({ word: w, hint: String(k.reason || '') });
    }
  }
  return out.slice(0, 30);
}

export async function album({ id, signal }) {
  // 专辑曲目接口一页最多 50 首，多了直接报 invalid param；先并行拿详情与第 1 页，再并行补余下页。
  const [info, first] = await Promise.all([
    albumInfo(id, signal),
    albumSongs(id, 1, 50, signal),
  ]);
  const tracks = first.songs.slice();
  let total = first.total || 0;
  if (first.songs.length > 0 && total > first.songs.length) {
    const maxPage = Math.min(10, Math.ceil(total / 50));
    const pages = [];
    for (let page = 2; page <= maxPage; page++) pages.push(page);
    const rest = await Promise.all(pages.map((p) => albumSongs(id, p, 50, signal)));
    for (const part of rest) {
      total = part.total || total;
      if (part.songs.length) tracks.push(...part.songs);
    }
  }
  if (!signal && tracks.some((t) => t && t.unavailable)) {
    await recheckMainAppAvailability(tracks);
  }
  const a = toAlbum(info);
  a.id = String(id);
  a.trackCount = total || a.trackCount;
  return { album: a, tracks };
}

async function resolveAuthorId(id) {
  const ref = String(id || '').trim();
  if (/^[1-9]\d*$/.test(ref)) return ref;
  const name = ref.replace(/^name:/, '').trim();
  if (!name) throw fail(T('找不到这个歌手'), 'unavailable');
  const result = await searchArtists(name, 1, 10);
  const ids = new Set();
  for (const item of result.lists) {
    const a = toArtist(item);
    if (a.name.trim().toLowerCase() === name.toLowerCase() && /^[1-9]\d*$/.test(a.id)) ids.add(a.id);
  }
  if (ids.size !== 1) throw fail(T('找不到这个歌手'), 'unavailable');
  return [...ids][0];
}

export async function artist({ id }) {
  const authorId = await resolveAuthorId(id);
  const [info, songs, albums] = await Promise.all([
    artistInfo(authorId),
    artistSongsPage(authorId, 1, 50, 'hot').catch(() => null),
    loadAllArtistAlbums(authorId).catch(() => []),
  ]);
  const base = toArtist(info);
  base.id = authorId;
  // Some public artist pages expose a discography but no ranked songs.
  // Keep the page usable and only show catalog hits with this exact ID.
  let tracks = songs?.songs || [];
  if (!songs && base.name) {
    const result = await searchSongs(base.name, 1, PAGE).catch(() => null);
    tracks = toTracks(result?.lists).filter((song) => song.artists.some((a) => a.id === authorId));
  }
  return { artist: base, tracks, albums, related: [] };
}

export async function artistSongs({ id, sort = 'hot', offset = 0, limit = 50 }) {
  const authorId = await resolveAuthorId(id);
  const pageSize = Math.min(100, Math.max(1, Number(limit) || 50));
  const off = Math.max(0, Number(offset) || 0);
  const page = Math.floor(off / pageSize) + 1;
  const order = sort === 'time' || sort === 'new' ? 'new' : 'hot';
  const res = await artistSongsPage(authorId, page, pageSize, order);
  const total = Number(res.total || 0);
  const more = res.songs.length > 0 && (total > 0 ? off + res.songs.length < total : res.songs.length >= pageSize);
  return { tracks: res.songs, total, more };
}

export async function playlists() {
  if (!loggedIn()) throw fail(T('请先登录酷狗账号'), 'signIn');
  return await myPlaylists();
}

export async function playlist({ id }) {
  const pid = String(id || '');
  if (DAILY_PLAYLIST.test(pid)) {
    if (!loggedIn()) throw fail(T('请先登录酷狗账号'), 'signIn');
    const daily = await dailySongs();
    const cover = daily.cover || ((daily.tracks.find((t) => t.album && t.album.imageUrl) || {}).album || {}).imageUrl || '';
    return {
      id: pid,
      name: T('每日推荐'),
      subtitle: T('按你的口味挑的'),
      description: T('每天更新'),
      imageUrl: cover,
      fixed: true,
      mine: false,
      trackCount: daily.tracks.length,
      tracks: daily.tracks,
    };
  }
  if (pid.indexOf('rank:') === 0) {
    const rankId = pid.slice(5);
    const [ranks, songs] = await Promise.all([
      rankList().catch(() => []),
      rankSongs(rankId, 1, TRACK_PAGE).catch(() => ({ songs: [], total: 0 })),
    ]);
    const meta = ranks.find((r) => r.id === rankId) || {};
    return {
      id: pid,
      name: meta.name || T('排行榜'),
      imageUrl: meta.imageUrl || '',
      description: meta.description || '',
      trackCount: songs.total,
      plays: meta.plays || 0,
      tracks: songs.songs,
    };
  }
  if (pid.indexOf('special:') === 0) {
    // 搜索回来的歌单只有 specialid，转成 global_collection_id 再查。
    const specialId = pid.slice(8);
    const r = await api('/v3/get_list_info', {
      method: 'POST',
      router: 'pubsongs.kugou.com',
      data: { data: [{ specialid: Number(specialId) }], userid: Number(auth().userid) || 0, token: auth().token },
    });
    const data = (r.json && r.json.data) || [];
    const one = Array.isArray(data) ? data[0] : data;
    if (one && one.global_collection_id) return await playlist({ id: one.global_collection_id });
    throw fail(T('这个歌单打不开'), 'unavailable');
  }
  const [info, songs, meta] = await Promise.all([
    listInfo(pid),
    loadListTracks(pid),
    myListMeta(pid).catch(() => null),
  ]);
  const a = toPlaylist(Object.assign({}, info, { global_collection_id: pid }));
  a.tracks = songs.tracks;
  a.trackCount = songs.recovered ? songs.total : songs.total || a.trackCount;
  if (!songs.recovered && !a.tracks.length && a.trackCount > 0) {
    const files = await ownerFiles(pid, a.trackCount);
    a.tracks = await tracksFromListPage(pid, files);
    a.trackCount = files.length;
  }
  if (!a.imageUrl) {
    const fallbackCover = firstTrackCover(songs.tracks);
    if (fallbackCover) {
      a.imageUrl = fallbackCover;
      const set = imgSet(fallbackCover);
      if (set) a.images = set;
      rememberPlaylistCover(pid, fallbackCover);
    }
  }
  // 歌单详情页的心形只认这里回的 saved / fixed（宿主 remote.dart 靠它渲染）。
  if (meta) {
    a.mine = meta.mine;
    a.saved = meta.saved;
    a.fixed = meta.fixed;
  }
  return a;
}

// 「我喜欢」里有已下架的占位条目（只有 fileid，没有 hash），按 offset 直接翻页会和
// 上一页最后一条重复。所以整表拉一次缓存起来，按 offset 切窗口。
let likedAllCache = { tracks: null, at: 0, count: 0 };

async function likedAll() {
  if (likedAllCache.tracks && Date.now() - likedAllCache.at < 60 * 1000) return likedAllCache;
  const res = await loadListTracks(likedGid(), 8);
  likedAllCache = { tracks: res.tracks, at: Date.now(), count: res.total || res.tracks.length };
  return likedAllCache;
}

export async function liked({ offset }) {
  if (!loggedIn()) throw fail(T('请先登录酷狗账号'), 'signIn');
  const off = Math.max(0, Number(offset || 0));
  const all = await likedAll();
  return { tracks: all.tracks.slice(off, off + 100), more: off + 100 < all.tracks.length };
}

let likedCache = { hashes: null, at: 0 };

async function likedHashes() {
  if (likedCache.hashes && Date.now() - likedCache.at < 60 * 1000) return likedCache.hashes;
  const all = await likedAll();
  const hashes = new Set();
  for (const t of all.tracks) hashes.add(parseId(t.id).hash);
  likedCache = { hashes, at: Date.now() };
  return hashes;
}

export async function isLiked({ ids }) {
  const list = ids || [];
  if (!loggedIn()) return list.map(() => false);
  let hashes;
  try { hashes = await likedHashes(); } catch (e) { return list.map(() => false); }
  return list.map((id) => hashes.has(parseId(id).hash));
}

// 收藏时酷狗要求带曲名，空名字会被判成非法条目（error_code 20010）。
// TRACK_META 只在本次进程里、且歌曲经过 toTrack 时才有值：应用重启后直接放
// 上次的队列、或者歌单走了磁盘缓存，这里就是空的。那就按 hash 问一次匿名
// 的 playInfo 接口把名字补回来（它不需要登录，也不需要签名）。
async function trackNameOf(hash) {
  const cached = TRACK_META.get(hash) || TRACK_META.get(String(hash || '').toLowerCase());
  if (cached) return cached;
  const h = String(hash || '').toUpperCase();
  if (!h) return '';
  const ext = externalTrackForHash(h);
  if (ext && ext.name) {
    const full = ext.artist ? String(ext.artist) + ' - ' + String(ext.name) : String(ext.name);
    if (TRACK_META.size > 2000) TRACK_META.clear();
    TRACK_META.set(String(hash).toLowerCase(), full);
    return full;
  }
  const d = await httpJson('https://m.kugou.com/app/i/getSongInfo.php?cmd=playInfo&hash=' + h);
  let name = String((d && (d.songName || d.songname)) || '').trim();
  if (!name && d && d.fileName) {
    // fileName 是「歌手 - 歌名」整串，剥掉歌手部分。
    const full = String(d.fileName).trim();
    const singer = String(d.author_name || '').trim();
    name = singer && full.startsWith(singer + ' - ') ? full.slice(singer.length + 3).trim() : full;
  }
  if (!name) return '';
  if (TRACK_META.size > 2000) TRACK_META.clear();
  TRACK_META.set(String(hash), name);
  return name;
}

export async function like({ id, on }) {
  if (!loggedIn()) throw fail(T('请先登录酷狗账号'), 'signIn');
  // 这行日志是排障用的锚点：宿主点红心后如果日志里没有它，说明请求根本没到插件。
  console.log('kugou-lite: like ' + id + ' on=' + (on ? 1 : 0));
  const t = parseId(id);
  const a = auth();
  const listid = 2;
  if (on) {
    // 已经在「我喜欢」里就别再发一次：add_song 不是幂等的，重复调会在歌单里
    // 留下两条同样的歌。
    try {
      if ((await likedHashes()).has(t.hash)) return;
    } catch (e) { /* 查不到就按没收藏处理，让酷狗自己判 */ }
    const name = await trackNameOf(t.hash);
    // 名字补不到就别发：空名字会在酷狗里留下一条没有标题的收藏，
    // 而且接口会回 20010，让人误以为是网络问题。
    if (!name) throw fail(T('这首歌查不到曲名，没法收藏到酷狗'), 'unsupported');
    const r = await api('/cloudlist.service/v6/add_song', {
      method: 'POST',
      params: { last_time: Math.floor(Date.now() / 1000), last_area: 'gztx', userid: Number(a.userid) || 0, token: a.token },
      data: {
        userid: Number(a.userid) || 0,
        token: a.token,
        listid,
        list_ver: 0,
        type: 0,
        slow_upload: 1,
        scene: 'false;null',
        data: [{
          number: 1,
          name,
          hash: t.hash.toUpperCase(),
          size: 0,
          sort: 0,
          timelen: t.seconds * 1000,
          bitrate: 0,
          album_id: t.albumId,
          mixsongid: t.audioId,
        }],
      },
    });
    const ok = (r.json && (r.json.status === 1 || (r.json.data && r.json.data.status === 1))) || false;
    if (!ok) throw fail(T('收藏失败，请稍后再试'));
    console.log('kugou-lite: 已收藏 ' + name);
  } else {
    // 取消收藏要酷狗那边的 fileid，从「我喜欢」里按 hash 找。
    const fileid = await findLikedFileId(t.hash);
    if (!fileid) throw fail(T('这首歌不在「我喜欢」里'));
    const r = await api('/v4/delete_songs', {
      method: 'POST',
      router: 'cloudlist.service.kugou.com',
      data: { listid, userid: Number(a.userid) || 0, data: [{ fileid }], type: 0, token: a.token, list_ver: 0 },
    });
    const ok = (r.json && (r.json.status === 1 || (r.json.data && r.json.data.status === 1))) || false;
    if (!ok) throw fail(T('取消收藏失败，请稍后再试'));
  }
  likedCache = { hashes: null, at: 0 };
  likedAllCache = { tracks: null, at: 0, count: 0 };
}

async function findLikedFileId(hash) {
  const target = String(hash).toUpperCase();
  let likedMeta = null;
  let begin = 0;
  for (let i = 0; i < 12; i++) {
    const r = await api('/pubsongs/v2/get_other_list_file_nofilt', {
      params: {
        area_code: 1, begin_idx: begin, plat: 1, type: 1, mode: 1, personal_switch: 1,
        pagesize: TRACK_PAGE, global_collection_id: likedGid(),
      },
    });
    const data = (r.json && r.json.data) || {};
    const songs = data.songs || [];
    for (const s of songs) {
      let h = String(s.hash || '').toUpperCase();
      if (!h && s.fileid) {
        // 无版权占位条目的真实 hash 要从云歌单接口的元数据里拿。
        if (!likedMeta) likedMeta = await cloudListMeta(likedGid()).catch(() => null);
        const m = likedMeta && likedMeta.get(Number(s.fileid));
        h = String((m && m.hash) || '').toUpperCase();
      }
      if (h === target) return Number(s.fileid || 0) || 0;
    }
    begin += songs.length;
    if (!songs.length || (data.count && begin >= data.count)) break;
  }
  return 0;
}

// 兼容旧版：仅当宿主未传 quality 时才回退读旧插件设置。
function resolveRequestedQuality(quality) {
  const q = String(quality || '').trim();
  if (q && Object.prototype.hasOwnProperty.call(QUALITY_CHAIN, q)) return q;
  let v = '';
  try { v = String(host.setting('quality') || '').trim(); } catch (e) { v = ''; }
  return Object.prototype.hasOwnProperty.call(QUALITY_CHAIN, v) ? v : 'hires';
}

export async function qualities({ id, signal, matching = false }) {
  const t = parseId(id);
  if (!t.hash) return [];
  const fallbackAll = () => KUGOU_AUDIO_TIERS.map((tier) => ({ id: tier, available: true }));
  let priv = null;
  try {
    priv = await fetchKugouPrivilege(t.hash, t.albumId, signal);
  } catch (e) {
    if (matching) throw e;
    return fallbackAll();
  }
  const goods = (priv && Array.isArray(priv.relate_goods)) ? priv.relate_goods : [];
  if (!goods.length && matching) throw new Error('missing quality data');
  if (!goods.length) return fallbackAll();

  const found = {};
  for (const g of goods) {
    const tid = tierIdFromGood(g);
    if (!tid || found[tid]) continue;
    const info = g.info || {};
    const rawBr = Number(info.bitrate || g.bitrate || 0);
    // 酷狗 privilege 接口的 bitrate 通常是 kbps（含 DSD256=11289 / DSD512=22579），
    // 而音频 bps 至少 32000，所以用 32000 作为分界。
    const bitRate = rawBr > 0 && rawBr < 32000 ? rawBr * 1000 : rawBr;
    const size = Number(info.filesize || g.filesize || 0);
    const format = String(info.extname || g.extname || '').toLowerCase();
    const privCode = Number(g.privilege || 0);
    const noCopyright = privCode === 5;
    const needsVip = privCode >= 10;
    // 未登录或已确认非 VIP 时置灰禁用；已登录但尚未拉取 VIP 状态时保留可点并标注 VIP，交由 stream 实测。
    const knownNonVip = !loggedIn() || (checkinCache && checkinCache.at > 0 && !checkinCache.vip);
    const locked = noCopyright || (needsVip && knownNonVip);
    found[tid] = {
      id: tid,
      bitRate,
      size,
      format,
      available: !locked,
      reason: noCopyright ? T('暂无版权') : (needsVip && !isVip() ? 'VIP' : ''),
    };
  }
  if (!Object.keys(found).length) {
    if (matching) throw new Error('missing supported tiers');
    return fallbackAll();
  }

  const out = [];
  for (const tier of KUGOU_AUDIO_TIERS) {
    if (found[tier]) {
      out.push(found[tier]);
    } else {
      out.push({ id: tier, available: false, reason: T('此歌曲暂无') });
    }
  }
  return out;
}

export async function stream({ id, quality }) {
  const t = parseId(id);
  if (!t.hash) throw fail(T('这首歌没有可播放的地址'), 'unavailable');
  const q = resolveRequestedQuality(quality);
  return await songUrl(t.hash, t.albumId, t.audioId, q);
}

export async function lyrics({ id }) {
  const t = parseId(id);
  if (!t.hash) return { lrc: '', lines: [] };
  const search = await httpJson(
    'https://krcs.kugou.com/search?ver=1&man=yes&client=pc&keyword=' +
    encodeURIComponent('') +
    '&duration=' + encodeURIComponent(String(t.seconds || 0)) +
    '&hash=' + encodeURIComponent(t.hash.toUpperCase()),
  );
  const candidates = Array.isArray(search?.candidates) ? search.candidates : [];
  const hash = t.hash.toUpperCase();
  const first = candidates.find(c => c?.id && (!c.hash || String(c.hash).toUpperCase() === hash));
  if (!first) return { lrc: '', lines: [] };
  const translated = candidates.find(c => c?.id && String(c.hash || '').toUpperCase() === hash &&
    (c.has_translate === true || String(c.has_translate) === '1'));
  for (const cand of translated && translated.id !== first.id ? [translated, first] : [first]) {
    const dl = await httpJson(
      'https://lyrics.kugou.com/download?ver=1&client=pc&fmt=lrc&charset=utf8&id=' +
      encodeURIComponent(cand.id) + '&accesskey=' + encodeURIComponent(cand.accesskey || ''),
    );
    if (typeof dl?.content !== 'string' || dl.content.length > 512 * 1024) continue;
    let lrc;
    try { lrc = b64ToText(dl.content); } catch (_) { continue; }
    const lines = parseLrc(lrc, dl.translation);
    if (!lines.some(l => l.text)) continue;
    if (cand !== first && !lines.some(l => l.translation)) continue;
    return { lrc, lines };
  }
  return { lrc: '', lines: [] };
}

const KUGOU_COMMENT_CODE = 'fc4be23b4e972707f36b8a828a93ba8a';
const KUGOU_ALBUM_COMMENT_CODE = '94f1792ced1df89aa68a7939eaf2efca';
const COMMENT_PAGE_SIZE = 20;

function parseKugouPage(cursor, offset) {
  const m = /^p(\d+)$/.exec(String(cursor || '').trim());
  if (m) return Math.max(1, Number(m[1]) || 1);
  const off = Math.max(0, Math.floor(Number(offset || 0)));
  return Math.floor(off / COMMENT_PAGE_SIZE) + 1;
}

function parseKugouTime(c) {
  const ts = Number(c && c.addtimestamp);
  if (ts > 0) return ts > 1e12 ? ts : ts * 1000;
  const s = String((c && c.addtime) || '').trim();
  if (!s) return 0;
  const parsed = Date.parse(s.replace(' ', 'T') + '+08:00');
  return Number.isFinite(parsed) && parsed > 0 ? parsed : 0;
}

function parseKugouLocation(c) {
  if (!c || typeof c !== 'object') return '';
  if (c.location) return String(c.location).trim();
  if (typeof c.extdata === 'string' && c.extdata.startsWith('{')) {
    try {
      const ex = JSON.parse(c.extdata);
      if (ex && ex.city) return String(ex.city).trim();
    } catch (e) { /* 忽略 */ }
  }
  return '';
}

function parseKugouCommentImages(raw) {
  const seen = new Set();
  const out = [];
  const push = (val) => {
    if (!val) return;
    if (Array.isArray(val)) {
      for (const item of val) push(item);
      return;
    }
    if (typeof val === 'object') {
      push(val.url || val.pic_url || val.picUrl || val.origin_url || val.imageUrl || val.img);
      return;
    }
    let u = String(val).trim();
    if (!u) return;
    if (u.startsWith('//')) u = 'https:' + u;
    if (!/^https?:\/\//i.test(u)) return;
    if (seen.has(u)) return;
    seen.add(u);
    out.push(u);
  };
  if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
    push(raw.images);
    push(raw.image);
    push(raw.pic);
    push(raw.pic_url);
  } else {
    push(raw);
  }
  return out;
}

function commentContext(value) {
  const id = String(value ?? '').trim();
  return id === '0' ? '' : id;
}

function mapKugouComment(c, defaultContext) {
  if (!c || typeof c !== 'object') return null;
  const text = String(c.content || '').trim();
  const images = parseKugouCommentImages(c);
  if (!text && !images.length) return null;
  const likeObj = (c.like && typeof c.like === 'object') ? c.like : {};
  const likes = Number(likeObj.likenum !== undefined ? likeObj.likenum : likeObj.count) || 0;
  const child = commentContext(c.special_child_id);
  if (child && defaultContext && child !== defaultContext) return null;
  const ctx = child || defaultContext;
  const out = {
    id: String(c.id || ''),
    text,
    user: {
      id: String(c.user_id || ''),
      name: String(c.user_name || ''),
      imageUrl: img(c.user_pic, 240),
    },
    time: parseKugouTime(c),
    likes: Math.max(0, likes),
    liked: Boolean(likeObj.haslike),
    replyCount: Math.max(0, Number(c.reply_num || c.comments_num || 0) || 0),
    location: parseKugouLocation(c),
    context: ctx,
  };
  if (images.length) out.images = images;
  const pcontent = String(c.pcontent || '').trim();
  const pimages = parseKugouCommentImages(c.pimages);
  if (pcontent || c.puser || pimages.length) {
    out.replyTo = {
      id: String(c.pid || ''),
      user: { name: String(c.puser || '') },
      text: pcontent,
    };
    if (pimages.length) out.replyTo.images = pimages;
  }
  if (Array.isArray(c.replys) && c.replys.length) {
    const subs = [];
    for (const sub of c.replys) {
      const m = mapKugouComment(sub, ctx);
      if (m) subs.push(m);
    }
    if (subs.length) {
      out.replies = subs;
      if (out.replyCount < subs.length) out.replyCount = subs.length;
    }
  }
  return out;
}

function commentNumber(value) {
  if (typeof value !== 'number' && !(typeof value === 'string' && /^\d+$/.test(value.trim()))) return undefined;
  const n = Number(value);
  return Number.isSafeInteger(n) && n >= 0 ? n : undefined;
}

function commentQuery(t) {
  return '&extdata=' + encodeURIComponent(t.hash) + (t.audioId > 0 ? '&mixsongid=' + t.audioId : '');
}

function commentTotal(j) {
  return commentNumber(j?.combine_count) ?? commentNumber(j?.count);
}

async function commentResponse(code, extraQuery, useHot, page, size) {
  const baseParams = 'code=' + code + '&p=' + page + '&pagesize=' + size + '&ver=10' + extraQuery;
  const url = useHot
    ? 'http://m.comment.service.kugou.com/r/v1/rank/topliked?' + baseParams
    : 'http://m.comment.service.kugou.com/index.php?r=commentsv2/getCommentWithLike&' + baseParams;
  const j = await httpJson(url);
  if (!j || (j.status != null && Number(j.status) !== 1) || Number(j.err_code || 0) ||
      (!Array.isArray(j.list) && commentTotal(j) === undefined)) throw new Error('Invalid comment response');
  return j;
}

// Share concurrent previews without retaining comment text or account data.
const pendingTotals = new Map();
function latestTotal(extra) {
  if (!pendingTotals.has(extra)) {
    pendingTotals.set(extra, commentResponse(KUGOU_COMMENT_CODE, extra, false, 1, 1)
      .then(commentTotal).catch(() => undefined).finally(() => pendingTotals.delete(extra)));
  }
  return pendingTotals.get(extra);
}

async function fetchKugouComments(code, extraQuery, defaultCtxFallback, { sort, offset, cursor }) {
  const off = Math.max(0, Math.floor(Number(offset || 0)));
  const rawCursor = String(cursor || '').trim();
  const hot = String(sort || 'hot') !== 'new';
  const fetchPage = async (useHot, page) => {
    const j = await commentResponse(code, extraQuery, useHot, page, COMMENT_PAGE_SIZE);
    // A song's discussion ID is distinct from its mixsongid. Only albums
    // supply a known discussion ID before the server responds.
    const child = commentContext(j.childrenid);
    if (child && defaultCtxFallback && child !== defaultCtxFallback) throw new Error('Invalid comment response');
    const defaultCtx = defaultCtxFallback || child;
    const raw = Array.isArray(j.list) ? j.list : [];
    const items = [];
    for (const c of raw) {
      const mapped = mapKugouComment(c, defaultCtx);
      if (mapped) items.push(mapped);
    }
    const total = commentTotal(j);
    // The displayed total can include floor replies. Only top-level rows
    // occupy pages, so prefer the server's page limit when available.
    const maxPage = commentNumber(j.maxPage);
    const position = useHot || !hot ? off + raw.length : page * COMMENT_PAGE_SIZE;
    const more = raw.length > 0 && (maxPage > 0 ? page < maxPage
      : total > 0 ? position < total : raw.length >= COMMENT_PAGE_SIZE);
    return { items, more, total, context: defaultCtx };
  };

  if (!hot) {
    const page = parseKugouPage(rawCursor, off);
    const { items, total, more } = await fetchPage(false, page);
    return { comments: items, total, more, cursor: more ? 'p' + (page + 1) : '', sorts: ['hot', 'new'] };
  }

  // Hot comments fallback continuation (after topliked is exhausted, continue
  // seamlessly through all comments like the official Kugou client).
  if (rawCursor.startsWith('fb:')) {
    const fbPage = parseKugouPage(rawCursor.slice(3), off);
    const { items, total, more } = await fetchPage(false, fbPage);
    return { comments: items, total, more, cursor: more ? 'fb:p' + (fbPage + 1) : '', sorts: ['hot', 'new'] };
  }

  const page = parseKugouPage(rawCursor, off);
  const hotRes = await fetchPage(true, page).catch(() => ({ items: [], more: false }));
  if (hotRes.more) {
    // The host retains the first page's total across pagination.
    let total = hotRes.total;
    if (code === KUGOU_COMMENT_CODE) total = page === 1 ? await latestTotal(extraQuery) : undefined;
    return { comments: hotRes.items, total, more: true, cursor: 'p' + (page + 1), sorts: ['hot', 'new'] };
  }

  // Kugou's topliked endpoint only returns comments above a like threshold and
  // can return empty (or finish early) even when the track has comments.
  // Once topliked is exhausted, append from getCommentWithLike so hot & latest
  // totals stay consistent and never falsely show "no comments".
  const fbRes = await fetchPage(false, 1).catch((err) => {
    if (!hotRes.items.length) throw err;
    return { items: [], more: false };
  });
  if (hotRes.context && fbRes.context && hotRes.context !== fbRes.context) {
    return { comments: hotRes.items, more: false, cursor: '', sorts: ['hot', 'new'] };
  }
  const seen = new Set(hotRes.items.map((c) => c.id));
  const extra = fbRes.items.filter((c) => c.id && !seen.has(c.id));
  if (hotRes.items.length === 0 && page === 1 && extra.length > 1) {
    extra.sort((a, b) => (b.likes - a.likes) || (b.time - a.time));
  }
  const combined = [...hotRes.items, ...extra];
  const total = code === KUGOU_COMMENT_CODE ? fbRes.total : Math.max(hotRes.total || 0, fbRes.total || 0, combined.length);
  const more = fbRes.more;
  return {
    comments: combined,
    total,
    more,
    cursor: more ? 'fb:p2' : '',
    sorts: ['hot', 'new'],
  };
}

async function fetchKugouCommentReplies(code, childrenid, tid, mixsongid, { offset, cursor }) {
  if (!tid || !childrenid) return { comments: [], total: 0, more: false, cursor: '' };
  const off = Math.max(0, Math.floor(Number(offset || 0)));
  const page = parseKugouPage(cursor, off);
  const params = {
    code,
    childrenid,
    tid,
    p: page,
    pagesize: COMMENT_PAGE_SIZE,
    need_show_image: 1,
  };
  if (mixsongid > 0) params.mixsongid = mixsongid;
  const r = await api('/mcomment/v1/hot_replylist', { method: 'POST', params });
  const j = r?.json;
  if (!j || (j.status != null && Number(j.status) !== 1) || Number(j.err_code || j.error_code || 0) ||
      (commentContext(j.childrenid) && commentContext(j.childrenid) !== childrenid) ||
      (!Array.isArray(j.list) && commentNumber(j.comments_num ?? j.count) !== 0)) {
    throw fail(T('酷狗暂时无法加载回复，请稍后重试'), 'failed');
  }
  const raw = Array.isArray(j.list) ? j.list : [];
  const items = [];
  for (const c of raw) {
    const mapped = mapKugouComment(c, childrenid);
    if (mapped) items.push(mapped);
  }
  const total = Math.max(items.length, Number(j.comments_num || j.count || 0) || 0);
  const more = raw.length > 0 && off + raw.length < total;
  return { comments: items, total, more, cursor: more ? 'p' + (page + 1) : '' };
}

export async function comments({ id, sort, offset, cursor }) {
  const t = parseId(id);
  if (!t.hash) return { comments: [], total: 0, more: false, cursor: '', sorts: ['hot', 'new'] };
  const extra = commentQuery(t);
  return fetchKugouComments(KUGOU_COMMENT_CODE, extra, '', { sort, offset, cursor });
}

export async function commentReplies({ id, commentId, offset, cursor, context }) {
  const t = parseId(id);
  const tid = String(commentId || '').trim();
  let childrenid = commentContext(context);
  if (!childrenid && tid && t.hash) {
    const page = await commentResponse(KUGOU_COMMENT_CODE, commentQuery(t), false, 1, 1);
    childrenid = commentContext(page.childrenid);
  }
  return fetchKugouCommentReplies(KUGOU_COMMENT_CODE, childrenid, tid, t.audioId, { offset, cursor });
}

export async function albumComments({ id, sort, offset, cursor }) {
  const albumId = String(id || '').trim();
  if (!albumId) return { comments: [], total: 0, more: false, cursor: '', sorts: ['hot', 'new'] };
  return fetchKugouComments(KUGOU_ALBUM_COMMENT_CODE, '&childrenid=' + encodeURIComponent(albumId), albumId, { sort, offset, cursor });
}

export async function albumCommentReplies({ id, commentId, offset, cursor }) {
  const albumId = String(id || '').trim();
  const tid = String(commentId || '').trim();
  return fetchKugouCommentReplies(KUGOU_ALBUM_COMMENT_CODE, albumId, tid, 0, { offset, cursor });
}

export async function trackStats({ id }) {
  const t = parseId(id);
  if (!t.hash) return { likes: 0, comments: 0 };
  const tasks = [
    t.audioId > 0
      ? api('/count/v1/audio/mget_collect', { params: { mixsongids: String(t.audioId) } }).catch(() => null)
      : Promise.resolve(null),
    latestTotal(commentQuery(t)).then(async (total) => {
      if (total !== undefined) return total;
      const result = await api('/index.php', {
        router: 'sum.comment.service.kugou.com',
        params: { r: 'comments/getcommentsnum', code: KUGOU_COMMENT_CODE, hash: t.hash },
      }).catch(() => null);
      const j = result?.json;
      return commentNumber(j?.[t.hash] ?? j?.[t.hash.toLowerCase()] ?? j?.[t.hash.toUpperCase()]);
    }),
  ];
  const [collectRes, cmtRes] = await Promise.all(tasks);
  let likes = 0;
  const list = (collectRes && collectRes.json && collectRes.json.data && collectRes.json.data.list) || [];
  if (Array.isArray(list) && list[0]) {
    likes = Math.max(0, Number(list[0].count || 0) || 0);
  }
  return { likes, comments: cmtRes };
}

export async function chorus({ id }) {
  const t = parseId(id);
  if (!t.hash) return [];
  const data = JSON.stringify([{ hash: t.hash }]);
  const res = await httpJson(
    'https://expendablekmrcdn.kugou.com/v1/audio_climax/audio?data=' + encodeURIComponent(data),
  );
  const rows = (res && Array.isArray(res.data)) ? res.data : [];
  const out = [];
  for (const row of rows) {
    if (!row || typeof row !== 'object') continue;
    const startTime = Number(row.start_time || 0);
    let endTime = Number(row.end_time || 0);
    const len = Number(row.timelength || 0);
    if (endTime <= startTime && len > 0) endTime = startTime + len;
    if (startTime > 0 || endTime > 0) {
      out.push({ startTime, endTime: endTime > startTime ? endTime : 0 });
    }
  }
  return out;
}
// ── 写操作：云歌单那一族 ───────────────────────────────────
// 这一族接口的参数要 RSA 加密（p）、请求体要 AES-CBC 加密，所以走 cloudCall。
const CLOUD_ROUTER = 'cloudlist.service.kugou.com';
const nowSec = () => Math.floor(Date.now() / 1000);
const meId = () => Number(auth().userid) || 0;

function cloudRand(n) {
  const pool = '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ';
  let s = '';
  for (let i = 0; i < n; i++) s += pool.charAt(Math.floor(Math.random() * pool.length));
  return s;
}

// 歌单 id 是 collection_3_<userid>_<listid>_0，listid 就是中间那段。
function listIdOf(id) {
  const parts = String(id || '').split('_');
  if (parts.length >= 5 && parts[0] === 'collection') return Number(parts[3]) || 0;
  return 0;
}

/**
 * 调一次云歌单接口。
 * b64=true 时请求体发密文的 base64 文本（删除歌单要这样），否则发原始字节（改名、排序）。
 */
async function cloudCall(path, dataMap, opt) {
  const o = Object.assign({ router: CLOUD_ROUTER, b64: false, sign: false, params: {} }, opt || {});
  const a = auth();
  const aes = cloudRand(6);
  const h = md5(aes);
  const key = h.slice(0, 16);
  const iv = h.slice(16, 32);
  const clienttime = nowSec();
  // 这里 uid 必须当字符串放进 JSON，跟酷狗自己的拼法一致。
  const p = rsaPkcs1Hex(JSON.stringify({ aes, uid: String(a.userid), token: a.token }));
  const enc = cbcEncrypt(key, iv, utf8Bytes(JSON.stringify(dataMap)));
  const params = Object.assign({
    dfid: dfid(),
    mid: mid(),
    uuid: '-',
    appid: APPID,
    clientver: CLIENTVER,
    clienttime,
    key: md5(APPID + SALT_LITE + CLIENTVER + clienttime).toLowerCase(),
    p,
  }, o.params || {});
  let b64 = '';
  if (o.b64) {
    b64 = bytesToB64(enc);
    // 带 signature 的版本要把 base64 文本一起算进签名。
    if (o.sign) params.signature = signWith(params, SALT_LITE, b64);
  }
  return await api(path, {
    method: 'POST',
    params,
    router: o.router,
    bodyBytes: o.b64 ? null : enc,
    b64Body: b64,
    noSign: true,
    decrypt: { key, iv },
  });
}

// 我的歌单列表。/v7 要带 total_ver，但传 0 也能拿到全量。
let myListsCache = { at: 0, totalVer: 0, lists: [] };

async function allLists(force) {
  if (!force && myListsCache.lists.length && Date.now() - myListsCache.at < 30 * 1000) return myListsCache;
  const a = auth();
  const r = await api('/v7/get_all_list', {
    method: 'POST',
    router: CLOUD_ROUTER,
    params: { plat: 1, userid: meId(), token: a.token },
    data: { total_ver: 0, type: 2, page: 1, pagesize: 100 },
  });
  const data = (r.json && r.json.data) || {};
  myListsCache = { at: Date.now(), totalVer: Number(data.total_ver || 0), lists: data.info || [] };
  return myListsCache;
}

// 歌单里的原始条目（带 fileid），顺序就是界面上的顺序。
async function listFilesByGid(gid, maxPages) {
  const out = [];
  let begin = 0;
  for (let i = 0; i < (maxPages || 10); i++) {
    const r = await api('/pubsongs/v2/get_other_list_file_nofilt', {
      params: {
        area_code: 1, begin_idx: begin, plat: 1, type: 1, mode: 1, personal_switch: 1,
        pagesize: TRACK_PAGE, global_collection_id: gid,
      },
    });
    const data = (r.json && r.json.data) || {};
    const songs = data.songs || [];
    out.push(...songs);
    begin += songs.length;
    if (!songs.length || (data.count && begin >= data.count)) break;
  }
  return out;
}

function resetListCaches() {
  myListsCache = { at: 0, totalVer: 0, lists: [] };
  likedCache = { hashes: null, at: 0 };
  likedAllCache = { tracks: null, at: 0, count: 0 };
  cloudListMetaCache.clear();
}

function needLogin() {
  if (!loggedIn()) throw fail(T('请先登录酷狗账号'), 'signIn');
}

export async function createPlaylist({ name }) {
  needLogin();
  const a = auth();
  const title = String(name || '').trim();
  if (!title) throw fail(T('歌单名不能为空'));
  const r = await api('/cloudlist.service/v5/add_list', {
    method: 'POST',
    params: { last_time: nowSec(), last_area: 'gztx', userid: meId(), token: a.token },
    data: {
      userid: meId(),
      token: a.token,
      total_ver: 0,
      name: title,
      type: 0,
      source: 1,
      is_pri: 0,
      list_create_userid: meId(),
      list_create_listid: 0,
      list_create_gid: '',
      from_shupinmv: 0,
    },
  });
  const info = (r.json && r.json.data && r.json.data.info) || {};
  const listid = Number(info.list_create_listid || 0);
  if (!listid) throw fail(T('新建歌单失败，请稍后再试'));
  resetListCaches();
  return {
    id: 'collection_3_' + a.userid + '_' + listid + '_0',
    name: String(info.name || title),
    imageUrl: '',
    description: '',
    owner: '',
    subtitle: '',
    trackCount: 0,
    plays: 0,
    mine: true,
    saved: false,
    fixed: false,
    tracks: [],
  };
}

export async function renamePlaylist({ id, name }) {
  needLogin();
  const listid = listIdOf(id);
  const title = String(name || '').trim();
  if (!listid) throw fail(T('这个歌单不能改名'), 'unsupported');
  if (!title) throw fail(T('歌单名不能为空'));
  const lists = await allLists(true);
  const existing = lists.lists.find((x) => Number(x.listid) === listid);
  const a = auth();
  // total_ver 必须跟服务端一致，传 0 会返回 30203。
  const r = await cloudCall('/v1/modify_list', {
    total_ver: lists.totalVer,
    listid,
    type: 0,
    sort: 0,
    tags: String(existing?.tags || ''),
    intro: String(existing?.intro || ''),
    name: title,
  }, { params: { token: a.token, userid: meId(), last_time: nowSec(), last_area: 'gztx' } });
  const info = (r.json && r.json.data && r.json.data.info) || {};
  if (String(info.name || '') !== title) throw fail(T('改名失败，请稍后再试'));
  resetListCaches();
}

export async function updatePlaylist({ id, name, description, tags } = {}) {
  needLogin();
  const listid = listIdOf(id);
  const title = String(name || '').trim();
  if (!listid) throw fail(T('这个歌单不能编辑'), 'unsupported');
  if (!title) throw fail(T('歌单名不能为空'));
  const lists = await allLists(true);
  const existing = lists.lists.find((x) => Number(x.listid) === listid);
  const intro = description !== undefined ? String(description ?? '').trim() : String(existing?.intro || '');
  const tagStr = Array.isArray(tags)
    ? tags.map((x) => String(x || '').trim()).filter(Boolean).join(',')
    : String(existing?.tags || '');
  const a = auth();
  const r = await cloudCall('/v1/modify_list', {
    total_ver: lists.totalVer,
    listid,
    type: 0,
    sort: 0,
    tags: tagStr,
    intro,
    name: title,
  }, { params: { token: a.token, userid: meId(), last_time: nowSec(), last_area: 'gztx' } });
  const info = (r.json && r.json.data && r.json.data.info) || {};
  if (String(info.name || '') !== title) throw fail(T('更新歌单失败，请稍后再试'));
  resetListCaches();
}

export async function updatePlaylistCover({ id, dataBase64, mimeType } = {}) {
  needLogin();
  const listid = listIdOf(id);
  if (!listid) throw fail(T('这个歌单不能更换封面'), 'unsupported');
  const b64 = String(dataBase64 || '').trim();
  if (!b64) throw fail(T('图片数据为空'));
  const bytes = b64Bytes(b64);
  if (!bytes || !bytes.length) throw fail(T('图片数据无效'));
  const mime = String(mimeType || 'image/jpeg').toLowerCase();
  const extendName = mime.includes('png') ? '.png' : mime.includes('webp') ? '.webp' : mime.includes('gif') ? '.gif' : '.jpg';
  const now = new Date(Date.now() + 8 * 60 * 60 * 1000);
  const dateStr = now.getUTCFullYear()
    + String(now.getUTCMonth() + 1).padStart(2, '0')
    + String(now.getUTCDate()).padStart(2, '0');
  const uploadMd5 = md5(dateStr + 'hewry678WEK23D').toLowerCase();
  const uploadUrl = 'http://imgphp.kugou.com/imageupload/stream.php'
    + '?type=custom'
    + '&extendName=' + encodeURIComponent(extendName)
    + '&md5=' + encodeURIComponent(uploadMd5)
    + '&jsonResponse=1';
  const upRes = await fetch(uploadUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/octet-stream' },
    body: bytes,
  });
  let upJson = null;
  try {
    const raw = await upRes.text();
    upJson = JSON.parse(raw);
  } catch (_) {}
  if (!upRes.ok || !upJson || !upJson.IsSuccess || !upJson.FileName) {
    throw fail(T((upJson && upJson.Message) || '上传歌单封面失败，请稍后再试'));
  }
  const fileName = String(upJson.FileName).replace(/^custom\//, '');
  const picPath = 'custom/' + fileName;
  const lists = await allLists(true);
  const existing = lists.lists.find((x) => Number(x.listid) === listid) || {};
  const a = auth();
  const r = await cloudCall('/v1/modify_list', {
    total_ver: lists.totalVer,
    listid,
    type: Number(existing.type || 0),
    sort: 0,
    tags: String(existing.tags || ''),
    intro: String(existing.intro || ''),
    name: String(existing.name || ''),
    pic: picPath,
  }, { params: { token: a.token, userid: meId(), last_time: nowSec(), last_area: 'gztx' } });
  if (!okRes(r)) throw fail(T('设置歌单封面失败，请稍后再试'));
  const info = (r.json && r.json.data && r.json.data.info) || {};
  const coverUrl = img(info.pic || ('https://imge.kugou.com/' + picPath), 400);
  if (coverUrl) rememberPlaylistCover(id, coverUrl);
  resetListCaches();
  return { imageUrl: coverUrl };
}

export async function deletePlaylist({ id }) {
  needLogin();
  const listid = listIdOf(id);
  if (!listid) throw fail(T('这个歌单不能删除'), 'unsupported');
  const lists = await allLists(true);
  const entry = lists.lists.find((x) => Number(x.listid) === listid);
  // type=1 是收藏来的歌单，type=0 才是自己建的。
  const type = entry && Number(entry.type || 0) === 1 ? 1 : 0;
  const a = auth();
  const r = await cloudCall('/v2/delete_list', { listid, total_ver: 0, type }, {
    b64: true, sign: true,
    params: { token: a.token, userid: meId(), last_time: nowSec(), last_area: 'gztx' },
  });
  if (!okRes(r)) throw fail(T('删除歌单失败，请稍后再试'));
  resetListCaches();
}

export async function addToPlaylist({ id, trackIds, externalTracks }) {
  needLogin();
  const listid = listIdOf(id);
  if (!listid) throw fail(T('这个歌单不能添加歌曲'), 'unsupported');
  const ids = Array.isArray(trackIds) ? trackIds : [];
  const exts = Array.isArray(externalTracks) ? externalTracks : [];
  if (!ids.length && !exts.length) return;
  const a = auth();
  // 和收藏一样，酷狗要求带曲名，空名字会被判成非法条目（error_code 20010）。
  const rows = [];
  for (let i = 0; i < ids.length; i++) {
    const t = parseId(ids[i]);
    const name = await trackNameOf(t.hash);
    if (!name) throw fail(T('这首歌唱不了，换一首试试'));
    rows.push({
      number: rows.length + 1,
      name,
      hash: t.hash.toUpperCase(),
      size: 0,
      sort: 0,
      timelen: t.seconds * 1000,
      bitrate: 0,
      album_id: t.albumId,
      mixsongid: t.audioId,
    });
  }
  const pendingFallbacks = [];
  for (const ext of exts) {
    if (!ext || typeof ext !== 'object') continue;
    const src = String(ext.source || '').trim();
    const extId = String(ext.id || '').trim();
    const title = String(ext.name || '').trim();
    if (!src || !extId || !title) continue;
    const hash = md5(src + ':' + extId).toLowerCase();
    const rawArtistItems = Array.isArray(ext.artistItems) ? ext.artistItems : [];
    const artistItems = rawArtistItems
      .filter((a) => a && typeof a === 'object' && String(a.name || '').trim())
      .map((a) => ({ id: String(a.id || '').trim(), name: String(a.name || '').trim() }));
    const artists = artistItems.length
      ? artistItems.map((a) => a.name)
      : (Array.isArray(ext.artists)
        ? ext.artists.map((s) => String(s || '').trim()).filter(Boolean)
        : []);
    const artistStr = artists.join('、');
    const fullName = artistStr ? artistStr + ' - ' + title : title;
    const durMs = Math.max(0, Math.round(Number(ext.duration || 0)));
    const size = Math.max(1024, Math.round((durMs / 1000) * 16000));
    const cover = String(ext.imageUrl || '').trim().replace(/^http:\/\//i, 'https://');
    rows.push({
      number: rows.length + 1,
      name: fullName + '.mp3',
      hash: hash.toUpperCase(),
      size,
      sort: 0,
      timelen: durMs,
      bitrate: 128,
      album_id: 0,
      mixsongid: 0,
    });
    pendingFallbacks.push({
      hash,
      fullName,
      entry: {
        source: src,
        id: extId,
        name: title,
        artist: artistStr,
        artistItems,
        album: String(ext.album || '').trim(),
        albumId: String(ext.albumId || '').trim(),
        cover: /^https?:\/\//i.test(cover) ? cover : '',
        duration: durMs,
        explicit: true,
        at: Date.now(),
      },
    });
  }
  if (!rows.length) return;
  const r = await api('/cloudlist.service/v6/add_song', {
    method: 'POST',
    params: { last_time: nowSec(), last_area: 'gztx', userid: meId(), token: a.token },
    data: {
      userid: meId(),
      token: a.token,
      listid,
      list_ver: 0,
      type: 0,
      slow_upload: 1,
      scene: 'false;null',
      data: rows,
    },
  });
  if (!okRes(r)) throw fail(T('添加失败，请稍后再试'));
  if (pendingFallbacks.length) {
    const rawCur = load(EXTERNAL_TRACKS_KEY, {});
    const map = rawCur && typeof rawCur === 'object' && !Array.isArray(rawCur) ? rawCur : {};
    for (const item of pendingFallbacks) {
      map[item.hash] = item.entry;
      if (TRACK_META.size > 2000) TRACK_META.clear();
      TRACK_META.set(item.hash, item.fullName);
    }
    host.storage.set(EXTERNAL_TRACKS_KEY, map);
  }
  resetListCaches();
}

export async function removeFromPlaylist({ id, trackIds }) {
  needLogin();
  const listid = listIdOf(id);
  if (!listid) throw fail(T('这个歌单不能删除歌曲'), 'unsupported');
  const want = new Set((trackIds || []).map((tid) => parseId(tid).hash));
  if (!want.size) return;
  // 删歌要酷狗那边的 fileid，按 hash 在歌单里找。
  // 无版权占位条目的 hash 来自云歌单接口（旧列表里是空的），要从 cloudListMeta 对照。
  let files = await listFilesByGid(String(id));
  if (!files.length && isOwnCloudList(id)) files = await ownerFiles(id);
  const meta = files.some((s) => !s.hash && s.fileid) ? await cloudListMeta(String(id)).catch(() => null) : null;
  const rows = [];
  for (const s of files) {
    const m = meta && meta.get(Number(s.fileid));
    const hash = String(s.hash || (m && m.hash) || '').toLowerCase();
    if (want.has(hash)) rows.push({ fileid: Number(s.fileid || 0) });
  }
  if (!rows.length) throw fail(T('歌单里没有这些歌'));
  const a = auth();
  const r = await api('/v4/delete_songs', {
    method: 'POST',
    router: CLOUD_ROUTER,
    data: { listid, userid: meId(), data: rows, type: 0, token: a.token, list_ver: 0 },
  });
  if (!okRes(r)) throw fail(T('删除失败，请稍后再试'));
  resetListCaches();
}

export async function movePlaylistTrack({ id, from, to }) {
  needLogin();
  const listid = listIdOf(id);
  if (!listid) throw fail(T('这个歌单不能排序'), 'unsupported');
  // 列表里现在也显示占位条目，排序的下标必须和界面一致（不能再 filter 掉无 hash 的）。
  const files = await listFilesByGid(String(id));
  if (!files.length) throw fail(T('歌单里还没有歌'));
  const a1 = Math.max(0, Math.min(files.length - 1, Number(from) || 0));
  const a2 = Math.max(0, Math.min(files.length - 1, Number(to) || 0));
  if (a1 === a2) return;
  const order = files.slice();
  const moved = order.splice(a1, 1)[0];
  order.splice(a2, 0, moved);
  const data = order.map((s, i) => ({ fileid: Number(s.fileid || 0), sort: i + 1 }));
  const a = auth();
  const r = await cloudCall('/v1/modify_song_sort', { listid, list_ver: 0, type: 0, data }, {
    params: { token: a.token, userid: meId(), last_time: nowSec(), last_area: 'gztx' },
  });
  if (!okRes(r)) throw fail(T('排序失败，请稍后再试'));
}

export async function reorderPlaylists({ ids = [], mine = true } = {}) {
  needLogin();
  const type = mine ? 0 : 1;
  const all = await allLists(true);
  const group = sortCloudLists(all.lists || []).filter((x) => Number(x.type || 0) === type && Number(x.listid || 0) > 0);
  if (group.length <= 1) return;

  const fixed = group.filter((x) => Number(x.is_def || 0) > 0);
  const movable = group.filter((x) => Number(x.is_def || 0) === 0);
  const byListId = new Map(movable.map((x) => [Number(x.listid), x]));

  const ordered = [...fixed];
  const used = new Set(fixed.map((x) => Number(x.listid)));
  for (const raw of Array.isArray(ids) ? ids : []) {
    const lid = listIdOf(raw) || (Number.isFinite(Number(raw)) ? Number(raw) : 0);
    if (lid > 0 && byListId.has(lid) && !used.has(lid)) {
      ordered.push(byListId.get(lid));
      used.add(lid);
    }
  }
  for (const x of movable) {
    const lid = Number(x.listid);
    if (!used.has(lid)) {
      ordered.push(x);
      used.add(lid);
    }
  }
  if (ordered.length <= 1) return;

  const data = ordered.map((x, idx) => ({
    listid: Number(x.listid),
    type,
    sort: idx,
  }));
  const a = auth();
  const r = await cloudCall('/v1/modify_list_sort', {
    total_ver: Number(all.totalVer || 0),
    data,
  }, {
    params: { token: a.token, userid: meId(), last_time: nowSec(), last_area: 'gztx' },
  });
  if (!okRes(r)) throw fail(T('排序失败，请稍后再试'));
  resetListCaches();
}

// 收藏状态在界面里是按「我的歌单里有没有指向它」算的，所以这里也按同一个口径找。
// 先认来源 gid（收藏来的歌单一定带 list_create_gid），再退回按 listid 找自己的歌单：
// 反过来的话，别人的 listid 正好撞上自己某个歌单时会被误判成已收藏。
async function myListFor(gid, force) {
  const lists = await allLists(force === undefined ? true : force);
  const g = String(gid || '');
  const byGid = lists.lists.find((x) => String(x.list_create_gid || '') === g && g);
  if (byGid) return byGid;
  const parts = g.split('_');
  const mine = parts.length >= 5 && parts[0] === 'collection' &&
    String(parts[2]) === String(auth().userid);
  if (!mine) return null;
  const listid = Number(parts[3]) || 0;
  return lists.lists.find((x) => Number(x.listid) === listid) || null;
}

// 歌单详情页要回同一套「我的 / 已收藏 / 不可编辑」口径。
// 不是 collection_ 开头的（排行榜、搜索来的 special: 之类）不在「我的歌单」里。
async function myListMeta(gid) {
  const pid = String(gid || '');
  if (pid.indexOf('collection_') !== 0 || !loggedIn()) return null;
  const entry = await myListFor(pid, false).catch(() => null);
  if (!entry) return { mine: false, saved: false, fixed: false };
  const type = Number(entry.type || 0);
  return {
    mine: type === 0,
    saved: type === 1,
    fixed: Number(entry.is_def || 0) > 0,
  };
}

export async function savePlaylist({ id, on }) {
  needLogin();
  console.log('kugou-lite: savePlaylist ' + id + ' on=' + (on ? 1 : 0));
  const parts = String(id || '').split('_');
  if (parts.length < 5) throw fail(T('这个歌单打不开'), 'unavailable');
  const a = auth();
  if (on) {
    if (await myListFor(String(id))) return;
    // 收藏别人的歌单：把来源歌单的 userid/listid/gid 填进去，type 传 1。
    const info = await listInfo(String(id)).catch(() => ({}));
    const name = String(info.name || '') || T('歌单');
    const r = await api('/cloudlist.service/v5/add_list', {
      method: 'POST',
      params: { last_time: nowSec(), last_area: 'gztx', userid: meId(), token: a.token },
      data: {
        userid: meId(),
        token: a.token,
        total_ver: 0,
        name,
        type: 1,
        source: 1,
        is_pri: 0,
        list_create_userid: Number(parts[2]) || 0,
        list_create_listid: Number(parts[3]) || 0,
        list_create_gid: String(id),
        from_shupinmv: 0,
      },
    });
    const got = (r.json && r.json.data && r.json.data.info) || {};
    if (!Number(got.list_create_listid || 0)) throw fail(T('收藏歌单失败，请稍后再试'));
  } else {
    const entry = await myListFor(String(id));
    if (!entry) throw fail(T('还没有收藏这个歌单'));
    const type = Number(entry.type || 0) === 1 ? 1 : 0;
    const r = await cloudCall('/v2/delete_list', { listid: Number(entry.listid), total_ver: 0, type }, {
      b64: true, sign: true,
      params: { token: a.token, userid: meId(), last_time: nowSec(), last_area: 'gztx' },
    });
    if (!okRes(r)) throw fail(T('取消收藏失败，请稍后再试'));
  }
  resetListCaches();
  console.log('kugou-lite: ' + (on ? '已收藏歌单 ' : '已取消收藏歌单 ') + String(id));
}

export async function followArtist({ id, on }) {
  needLogin();
  const singerid = Number(id);
  if (!singerid) throw fail(T('这个歌手关注不了'), 'unsupported');
  const a = auth();
  const clienttime = nowSec();
  // 歌手 id 与 token 先用 AES-256-CBC 加密，再把临时 key 用 RSA 加密。
  const enc = aesHexKey(JSON.stringify({ singerid, token: a.token }));
  const p = rsaPkcs1Hex(JSON.stringify({ clienttime, key: enc.key }));
  const r = await api(on ? '/followservice/v3/follow_singer' : '/followservice/v3/unfollow_singer', {
    method: 'POST',
    params: { clienttime },
    data: { plat: 0, userid: meId(), singerid, source: 7, p, params: enc.hex },
  });
  if (!okRes(r)) throw fail(T(on ? '关注失败，请稍后再试' : '取消关注失败，请稍后再试'));
}

export async function recent() {
  needLogin();
  const a = auth();
  const r = await api('/playhistory/v1/get_songs', {
    method: 'POST',
    data: { token: a.token, userid: meId(), source_classify: 'app', to_subdivide_sr: 1 },
  });
  const songs = ((r.json && r.json.data) || {}).songs || [];
  return toTracks(songs.map((s) => Object.assign({}, s.info || {})));
}

function reportPlaybackOn() {
  try { return String(host.setting('reportPlayback')) === 'true'; } catch (e) { return true; }
}

export async function played({ id }) {
  if (!loggedIn() || !reportPlaybackOn()) return;
  const t = parseId(id);
  const a = auth();
  if (!t.audioId) return;
  await api('/playhistory/v1/upload_songs', {
    method: 'POST',
    params: { plat: 3 },
    data: { songs: [{ mxid: t.audioId, op: 1, ot: t.seconds, pc: 1 }], token: a.token, userid: meId() },
  });
}

// ── 右键菜单：手动签到 ────────────────────────────────────
// 菜单本身有 2 秒超时，这里绝不能联网，只读缓存。
export async function trackMenu() {
  // 没登录、或今天已经签过，就不往右键菜单里塞东西，免得菜单越来越长。
  // 缓存的日期必须是本机今天，否则昨天签过的记录会让今天的入口一直消失。
  if (!loggedIn()) return [];
  if (checkinCache && checkinCache.signed && checkinCache.day === dayOf(0)) return [];
  return [{ id: 'checkin', title: T('领取今日会员'), icon: 'check', danger: false }];
}

export async function menuAction({ id }) {
  if (String(id) !== 'checkin') return {};
  if (!loggedIn()) throw fail(T('请先登录酷狗账号'), 'signIn');
  const ck = await runCheckin(true);
  if (!ck) return { toast: T('签到失败，请稍后再试') };
  const days = T('本月已签') + ' ' + String(ck.days) + ' ' + T('天');
  if (ck.claimed) return { toast: T('签到成功') + '，' + days };
  if (ck.signed) return { toast: T('今天已经签过了') + '，' + days };
  return { toast: T('签到失败，请稍后再试') };
}

export async function clearCache() {
  resetListCaches();
  dailySongsCache = null;
  playlistCoversCache = null;
  const cache = cacheStoreApi();
  if (cache && typeof cache.clear === 'function') {
    cache.clear();
  }
  host.storage.remove(PLAYLIST_COVERS_KEY);
  cleanupLegacyKugouStorage();
  return { cleared: true };
}
