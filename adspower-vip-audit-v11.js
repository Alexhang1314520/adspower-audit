/**
 * AdsPower DH-MITM 双向翻译 — Surge Script v11（CWE-602 沙盒审计）
 * ============================================================
 * 完整中间人：双向密钥翻译，客户端/服务器双方无感知。
 *
 * 协议还原：
 *   fe/config 明文下发 {a: PUB_S, b: uuid}（无签名 → 可替换）
 *   客户端 kc = sha256(hex(DH(clientPvt, a)).padStart(512,'0'))
 *   请求：POST {a:uuid, b:clientPub, c:AES(kc.slice(0,16), 数据)}   [IV=key]
 *   响应：data.d = AES(kc.slice(-16), 数据)
 *
 * MITM 翻译（核心数学：shared_s = PUB_S^PVT_M2 = g^(serverPvt·mitmPvt2)）：
 *   1. fe/config 首拦 → 记录 PUB_S → 回 a=PUB_M
 *   2. 请求：解密 c（kc）→ 改写 → 用 ks 重加密 → b 替换为 PUB_M2 → 转发
 *   3. 响应：解密 d（ks）→ 改写 → 用 kc 重加密 → 回客户端
 *
 * 恢复：关闭 Surge 模块。
 */

var TAG = '[DH-MITM-V11]';
var P_HEX = '81d6781a3ebbed1e39cb83597ee7242918c5e0746a30b8359fb6ddd052a3627c5473fcd9649ce66c120563e36cada9f27be060590a4aee2710162f37f6e6cc58c0d0bab183ccc6de1b74198b6e2d2d15c04e97584d8c9c167b50529ba00f5fa67e60d93c6d7f57853b7d091d58b86fa2dacadaaf75f79ef878ad9e199240efac926045bc4f158630f19917cb11888d9d4d7d0256564633f9c2188f98c867c3c4055eca93a6239454be0334809ed965c7db8d6be71db2319ad3de739fd473ef23aa609eebc973994f54aef1326e236adae90daed89219e1698759ed307563fb3963199a111a13050e547df81bb6027d9baee2becbf53e7777bdc16d665c261003';
var PVT_M = '299762bf32b1763a60a411df88e437ca412d9db3f79c5185605d2c58282eb45f9874a79bfafa1b8fd12b9fcb0a42ababade9066622db9c32cd755fe1e182ff6c5839638a1a60c45b6fceb23f23467aa33bec5bf40e64a0152ab95c49b047b74ae7718b59501b144d37f20ff7be086f13eb7e82aa38e3329c4264be4e27acdf290aa25148b963bb45cd85985ce87a92602689bbac549755789c4da2a1166ea9e9c19f42929dc7996b306e18db5ef5241a6737344dd68b54999ed04ac8c31b0da2c2be53f4b2373ce1834aae254bb1791965d7d30421cc9528ef88d62729b3ab161890c6c67e87091c1d9565dba2235351db7e973a81495bdd5c5680d58cc65d0c';   // 客户端侧密钥（fe/config 下发的公钥对应私钥）
var PUB_M = '661e6a8382d31de1b650fd5b98ac143c52d15c3074143061338dce630235ebd2393855e8d7cd2ddcc15166c17930052e6df292b09847e069e32f13276ec9d96063fa41f77027b7c2fe620848b15bb6e7b941d6b7fc4d6b8ff58699eaa3ddeb3e8a2f42de2f95d69078e3b113ebf7d483fd86c8b0fd7e8df9cc4d0b99bbfa36b6f577bf7f476d2a0fe4f76cc67a8cd9ebd529907a2cf6f8cce040ec99ee4e5da715ec58b6eb1d28d32b5e8f3ce0fd04a494ae56ceb427e271c6cc88d7ba1050ba2394cc33d4c4b9f9bff70b8cce494b2d9658e85aa90342291386020b206115e2cbcf1119d066588ca507c924862dd111a98fd9b2bd679a1158e6ef58408db0c5';
var PVT_M2 = '3ea42eac6d323265bae33d1cdd006f8bb0f7c886093eaa140cd0471bc283e1309b4d8b75f0f73f7a2cdee17b77dfed18b9fad75cc35a52b848f4acaeb8ec8fe8bbde3ba87befdfa2c19e09d110a40d76ec32518e61d242eca576d09d0ab4ce3685253c5a599cbe8775fdb37160c0ddf6215224b8afb9a8bd7081f1747559ff76d456d11e7fcd5bd8e7dfa3957e22888de9699c84f297e2351814340320d1e61d252cf36fd844390f3c3e457ccf774f654551da6e0f0a0d0207b56f40f24fc4bf4c4b6510f1ca48b457fb16913ad616be510f113db19968b9e8c6d798a113d34e25802ba3c83c650df029e8f452dff6cc6d5842c531ada47606e2c0cbb9918a90'; // 服务器侧密钥（发给服务器的公钥对应私钥）
var PUB_M2 = '0f13ae93fe91e1224e1164de084043958d5f4ed1af60632935280ed02febdd2466da5f6667530fcaf2a0bb3fe36aabe18fb7d433727d576f798948dd26407915691064a8c3b523ca21190073eb0ddffa614e868463c8e9f3abf7a8e985ff94f11f508fdc03d4c5f66c5164cf2b09fcbb010068a8c5201f2116e632ca2121380c5d86de761bee08ecd78f4f933a887f564e7e6ebbd8c3efb81c78f1ce25272e8ee3a617aa1a0d79f156081efb025c068dcd3d68bf3762d40ca193f06cd56bbd282524a476d298e59576c2fdb6bdd3247ae876f68481efc1a2aebe7a2bd1d7cbec132dbe93e3f100c04e16ffbc0824a3b2a003c6aa73dcd57e4386ea5407439dbe';

// ================= 工具：hex/base64/utf8 =================
function b64ToBytes(b64) {
  var chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  var padCount = 0;
  var m = b64.match(/=+$/);
  if (m) { padCount = m[0].length; }
  var clean = b64.slice(0, b64.length - padCount);
  var bytes = [];
  var total = clean.length;
  for (var i = 0; i < total; i += 4) {
    var rem = Math.min(4, total - i);
    var n = [0,0,0,0];
    for (var j = 0; j < rem; j++) {
      var c = clean.charAt(i+j);
      n[j] = c === '=' ? 0 : chars.indexOf(c);
      if (n[j] < 0) n[j] = 0;
    }
    bytes.push((n[0] << 2) | ((n[1] >> 4) & 3));
    if (rem >= 3) bytes.push(((n[1] & 15) << 4) | ((n[2] >> 2) & 15));
    if (rem >= 4) bytes.push(((n[2] & 3) << 6) | n[3]);
  }
  return bytes;
}
function bytesToB64(bytes) {
  var chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  var out = '';
  for (var i = 0; i < bytes.length; i += 3) {
    var b0 = bytes[i], b1 = i+1 < bytes.length ? bytes[i+1] : -1, b2 = i+2 < bytes.length ? bytes[i+2] : -1;
    out += chars.charAt((b0 >> 2) & 63);
    out += chars.charAt(((b0 & 3) << 4) | ((b1 >= 0 ? (b1 >> 4) : 0) & 15));
    out += b1 < 0 ? '=' : chars.charAt(((b1 & 15) << 2) | ((b2 >= 0 ? (b2 >> 6) : 0) & 3));
    out += b2 < 0 ? '=' : chars.charAt(b2 & 63);
  }
  return out;
}
function bytesToHexStr(bytes) {
  var hx = '0123456789abcdef', out = '';
  for (var i = 0; i < bytes.length; i++) out += hx.charAt((bytes[i] >> 4) & 15) + hx.charAt(bytes[i] & 15);
  return out;
}
function utf8BytesToStr(bytes) {
  var out = '', i = 0;
  while (i < bytes.length) {
    var b = bytes[i];
    if (b < 0x80) { out += String.fromCharCode(b); i += 1; }
    else if (b < 0xE0) { out += String.fromCharCode(((b & 31) << 6) | (bytes[i+1] & 63)); i += 2; }
    else if (b < 0xF0) { out += String.fromCharCode(((b & 15) << 12) | ((bytes[i+1] & 63) << 6) | (bytes[i+2] & 63)); i += 3; }
    else {
      var cp = ((b & 7) << 18) | ((bytes[i+1] & 63) << 12) | ((bytes[i+2] & 63) << 6) | (bytes[i+3] & 63);
      cp -= 0x10000;
      out += String.fromCharCode(0xD800 + (cp >> 10), 0xDC00 + (cp & 1023));
      i += 4;
    }
  }
  return out;
}
function strToUtf8Bytes(s) {
  var data = [];
  for (var i = 0; i < s.length; i++) {
    var c = s.charCodeAt(i);
    if (c < 0x80) data.push(c);
    else if (c < 0x800) { data.push(0xC0 | (c >> 6), 0x80 | (c & 63)); }
    else if (c >= 0xD800 && c <= 0xDBFF && i + 1 < s.length) {
      var c2 = s.charCodeAt(i + 1);
      var cp = 0x10000 + ((c - 0xD800) << 10) + (c2 - 0xDC00);
      data.push(0xF0 | (cp >> 18), 0x80 | ((cp >> 12) & 63), 0x80 | ((cp >> 6) & 63), 0x80 | (cp & 63));
      i++;
    }
    else { data.push(0xE0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63)); }
  }
  return data;
}

// ================= SHA-256 =================
var K256 = [
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
function rotr32(x, n) { return ((x >>> n) | (x << (32 - n))) >>> 0; }
function sha256Bytes(bytes) {
  var H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  var msg = bytes.slice(), bitLen = bytes.length * 8;
  msg.push(0x80);
  while (msg.length % 64 !== 56) msg.push(0);
  msg.push(0,0,0,0, (bitLen >>> 24) & 255, (bitLen >>> 16) & 255, (bitLen >>> 8) & 255, bitLen & 255);
  var w = new Array(64);
  for (var blk = 0; blk < msg.length; blk += 64) {
    var t;
    for (t = 0; t < 16; t++) w[t] = ((msg[blk+t*4] << 24) | (msg[blk+t*4+1] << 16) | (msg[blk+t*4+2] << 8) | msg[blk+t*4+3]) >>> 0;
    for (t = 16; t < 64; t++) {
      var s0 = rotr32(w[t-15],7) ^ rotr32(w[t-15],18) ^ (w[t-15] >>> 3);
      var s1 = rotr32(w[t-2],17) ^ rotr32(w[t-2],19) ^ (w[t-2] >>> 10);
      w[t] = (w[t-16] + s0 + w[t-7] + s1) >>> 0;
    }
    var a=H[0],b=H[1],c=H[2],d=H[3],e=H[4],f=H[5],g=H[6],h=H[7];
    for (t = 0; t < 64; t++) {
      var S1 = rotr32(e,6) ^ rotr32(e,11) ^ rotr32(e,25);
      var ch = (e & f) ^ (~e & g);
      var t1 = (h + S1 + ch + K256[t] + w[t]) >>> 0;
      var S0 = rotr32(a,2) ^ rotr32(a,13) ^ rotr32(a,22);
      var maj = (a & b) ^ (a & c) ^ (b & c);
      var t2 = (S0 + maj) >>> 0;
      h=g; g=f; f=e; e=(d + t1) >>> 0; d=c; c=b; b=a; a=(t1 + t2) >>> 0;
    }
    H[0]=(H[0]+a)>>>0; H[1]=(H[1]+b)>>>0; H[2]=(H[2]+c)>>>0; H[3]=(H[3]+d)>>>0;
    H[4]=(H[4]+e)>>>0; H[5]=(H[5]+f)>>>0; H[6]=(H[6]+g)>>>0; H[7]=(H[7]+h)>>>0;
  }
  var out = [];
  for (var i = 0; i < 8; i++) out.push((H[i]>>>24)&255,(H[i]>>>16)&255,(H[i]>>>8)&255,H[i]&255);
  return out;
}
function sha256HexFromAscii(str) {
  return bytesToHexStr(sha256Bytes(strToUtf8Bytes(str)));
}

// ================= AES-128-CBC =================
var SBOX = [
  0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
  0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
  0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
  0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
  0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
  0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
  0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
  0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
  0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
  0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
  0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
  0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
  0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
  0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
  0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
  0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16];
var INV_SBOX = new Array(256);
for (var _i = 0; _i < 256; _i++) INV_SBOX[SBOX[_i]] = _i;
var RCON = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36];

function xt(x) { return ((x << 1) ^ ((x & 0x80) ? 0x1b : 0)) & 0xff; }
function mul2(a, b) {
  var r = 0;
  while (b) { if (b & 1) r ^= a; a = xt(a); b >>= 1; }
  return r & 0xff;
}
function keyExpansion(key) {
  var w = key.slice();
  for (var i = 16; i < 176; i += 4) {
    var t0 = w[i-4], t1 = w[i-3], t2 = w[i-2], t3 = w[i-1];
    if (i % 16 === 0) {
      var save = t0;
      t0 = SBOX[t1] ^ RCON[(i/16) - 1];
      t1 = SBOX[t2]; t2 = SBOX[t3]; t3 = SBOX[save];
    }
    w.push(w[i-16] ^ t0); w.push(w[i-15] ^ t1); w.push(w[i-14] ^ t2); w.push(w[i-13] ^ t3);
  }
  return w;
}
function addRK(s, w, off) { for (var i = 0; i < 16; i++) s[i] ^= w[off + i]; }
function shiftRowsE(s) {
  var t;
  t=s[1]; s[1]=s[5]; s[5]=s[9]; s[9]=s[13]; s[13]=t;
  t=s[2]; s[2]=s[10]; s[10]=t; t=s[6]; s[6]=s[14]; s[14]=t;
  t=s[15]; s[15]=s[11]; s[11]=s[7]; s[7]=s[3]; s[3]=t;
}
function shiftRowsD(s) {
  var t;
  t=s[13]; s[13]=s[9]; s[9]=s[5]; s[5]=s[1]; s[1]=t;
  t=s[2]; s[2]=s[10]; s[10]=t; t=s[6]; s[6]=s[14]; s[14]=t;
  t=s[3]; s[3]=s[7]; s[7]=s[11]; s[11]=s[15]; s[15]=t;
}
function mixColsE(s) {
  for (var i = 0; i < 4; i++) {
    var a0=s[i*4], a1=s[i*4+1], a2=s[i*4+2], a3=s[i*4+3];
    s[i*4]   = xt(a0) ^ (xt(a1)^a1) ^ a2 ^ a3;
    s[i*4+1] = a0 ^ xt(a1) ^ (xt(a2)^a2) ^ a3;
    s[i*4+2] = a0 ^ a1 ^ xt(a2) ^ (xt(a3)^a3);
    s[i*4+3] = (xt(a0)^a0) ^ a1 ^ a2 ^ xt(a3);
  }
}
function mixColsD(s) {
  for (var i = 0; i < 4; i++) {
    var a0=s[i*4], a1=s[i*4+1], a2=s[i*4+2], a3=s[i*4+3];
    var r0 = mul2(a0,14)^mul2(a1,11)^mul2(a2,13)^mul2(a3,9);
    var r1 = mul2(a0,9)^mul2(a1,14)^mul2(a2,11)^mul2(a3,13);
    var r2 = mul2(a0,13)^mul2(a1,9)^mul2(a2,14)^mul2(a3,11);
    var r3 = mul2(a0,11)^mul2(a1,13)^mul2(a2,9)^mul2(a3,14);
    s[i*4]=r0; s[i*4+1]=r1; s[i*4+2]=r2; s[i*4+3]=r3;
  }
}
function aesBlockEnc(input, w) {
  var s = input.slice();
  addRK(s, w, 0);
  for (var r = 1; r <= 10; r++) {
    for (var i = 0; i < 16; i++) s[i] = SBOX[s[i]];
    shiftRowsE(s);
    if (r < 10) mixColsE(s);
    addRK(s, w, r * 16);
  }
  return s;
}
function aesBlockDec(input, w) {
  var s = input.slice();
  addRK(s, w, 160);
  for (var r = 9; r >= 0; r--) {
    shiftRowsD(s);
    for (var i = 0; i < 16; i++) s[i] = INV_SBOX[s[i]];
    addRK(s, w, r * 16);
    if (r > 0) mixColsD(s);
  }
  return s;
}
function xorBlk(a, b) { var r = []; for (var i = 0; i < 16; i++) r.push(a[i] ^ b[i]); return r; }
function aesCbcDecryptB64(b64, keyAscii) {
  var data = b64ToBytes(b64);
  var key = [], iv = [];
  for (var i = 0; i < 16; i++) { key.push(keyAscii.charCodeAt(i) & 255); iv.push(keyAscii.charCodeAt(i) & 255); }
  var w = keyExpansion(key);
  var out = [], prev = iv;
  for (var off = 0; off + 16 <= data.length; off += 16) {
    var blk = data.slice(off, off + 16);
    var dec = aesBlockDec(blk, w);
    out = out.concat(xorBlk(dec, prev));
    prev = blk;
  }
  if (out.length) {
    var padLen = out[out.length - 1];
    if (padLen >= 1 && padLen <= 16) {
      var ok = true;
      for (var k = out.length - padLen; k < out.length; k++) if (out[k] !== padLen) ok = false;
      if (ok) out = out.slice(0, out.length - padLen);
    }
  }
  return utf8BytesToStr(out);
}
function aesCbcEncryptB64(utf8Str, keyAscii) {
  var key = [], iv = [];
  for (var i = 0; i < 16; i++) { key.push(keyAscii.charCodeAt(i) & 255); iv.push(keyAscii.charCodeAt(i) & 255); }
  var data = strToUtf8Bytes(utf8Str);
  var padLen = 16 - (data.length % 16);
  for (i = 0; i < padLen; i++) data.push(padLen);
  var w = keyExpansion(key);
  var out = [], prev = iv;
  for (var off = 0; off < data.length; off += 16) {
    var blk = data.slice(off, off + 16);
    var enc = aesBlockEnc(xorBlk(blk, prev), w);
    prev = enc;
    out = out.concat(enc);
  }
  return bytesToB64(out);
}

// ================= DH modPow =================
function dhSharedSecretHex(peerPubHex, myPvtHex) {
  var P = BigInt('0x' + P_HEX);
  var pub = BigInt('0x' + peerPubHex);
  var pvt = BigInt('0x' + myPvtHex);
  var shared = 1n;
  var base = pub % P, e = pvt;
  while (e > 0n) {
    if (e & 1n) shared = (shared * base) % P;
    base = (base * base) % P;
    e >>= 1n;
  }
  return shared.toString(16).padStart(512, '0');
}

// ================= 密钥派生 =================
function kcFor(clientPubHex) {   // 客户端会话密钥（fe/config a=PUB_M 场景）
  return sha256HexFromAscii(dhSharedSecretHex(clientPubHex, PVT_M));
}
function ksFor() {               // 服务器会话密钥（服务器视为与 PUB_M2 协商）
  return sha256HexFromAscii(dhSharedSecretHex(P_HEX.length ? readPubS() : '', PVT_M2));
}
function readPubS() {
  var v = $persistentStore.read('ADS_PUB_S');
  return v || '';
}

// ================= 业务数据改写 =================
function patchBiz(obj) {
  if (!obj || typeof obj !== 'object') return obj;
  var d = obj.data && typeof obj.data === 'object' ? obj.data : null;
  if (!d) return obj;
  d.identity_id = '1';
  if (d.fee && typeof d.fee === 'object') d.fee.type = 'vip'; else d.fee = { type: 'vip' };
  if ('package' in d) d.package = '200';
  if ('account_num' in d) d.account_num = '999';
  if ('expired_account_num' in d) d.expired_account_num = '999';
  if ('all_user_num' in d) d.all_user_num = '999';
  if ('user_num' in d) d.user_num = '999';
  if ('is_free_company' in d) d.is_free_company = '0';
  var grants = ['FB_CLOUD_SYNC','FB_CLOUD_PASSWORD_MANAGER','AI_AGENT','RPAV2_PERM','RPA_PROCESS','WINDOWS_SYNC_OPERATE','FB_CLOUD_FBCC_PROXY_MANAGE','FB_CLOUD_APPLICATION_CENTER','FB_CLOUD_USER','FBCC_BATCH_MANAGE','ADMIN_USER_RECYCLE','ADMIN_MANAGE','LOCAL_API','TEAM_MANAGE'];
  if (Array.isArray(d.auth_list)) {
    for (var i = 0; i < grants.length; i++) if (d.auth_list.indexOf(grants[i]) === -1) d.auth_list.push(grants[i]);
  }
  if (d.product_info && typeof d.product_info === 'object') {
    if ('current_package' in d.product_info) d.product_info.current_package = '200';
    if ('current_account_num' in d.product_info) d.product_info.current_account_num = '999';
    if ('current_user_num' in d.product_info) d.product_info.current_user_num = '999';
  }
  return obj;
}

// ================= 主逻辑 =================
function mainResponse() {
  var url = $request.url || '';
  var method = ($request.method || 'GET').toUpperCase();
  var path = url.replace(/^https?:\/\/[^/]+/, '');

  var body = null;
  try { body = JSON.parse($response.body); } catch (e) { body = null; }
  if (!body || typeof body !== 'object') { $done({}); return; }

  // fe/config：记录服务器真公钥 → 回 MITM 公钥
  if (path.indexOf('sys/config/fe/config') !== -1) {
    if (body.data && body.data.a) {
      $persistentStore.write(body.data.a, 'ADS_PUB_S');
      body.data.a = PUB_M;
      console.log(TAG + ' fe/config: 记录 PUB_S 并下发 MITM 公钥');
      $done({ body: JSON.stringify(body) });
    } else { $done({}); }
    return;
  }

  // 加密响应（data.d）→ ks 解密 → 改写 → kc 重加密
  if (body.code === 0 && body.data && typeof body.data.d === 'string' && body.data.d.length > 8) {
    var pubS = readPubS();
    if (!pubS) { console.log(TAG + ' 无 PUB_S → 透传'); $done({}); return; }
    var ks = sha256HexFromAscii(dhSharedSecretHex(pubS, PVT_M2));
    var ksDec = ks.slice(-16);
    var plain = null;
    try { plain = aesCbcDecryptB64(body.data.d, ksDec); } catch (e) {
      console.log(TAG + ' ks 解密失败: ' + e); $done({}); return;
    }
    var inner = null;
    try { inner = JSON.parse(plain); } catch (e) { inner = null; }
    if (!inner) { console.log(TAG + ' 解密非 JSON → 透传'); $done({}); return; }

    inner = patchBiz(inner);

    var clientPub = $persistentStore.read('ADS_CLIENT_PUB') || '';
    if (!clientPub) { console.log(TAG + ' 无 clientPub → 回明文 code:0 空数据'); body.data = {}; $done({ body: JSON.stringify(body) }); return; }
    var kc = kcFor(clientPub);
    var kcDec = kc.slice(-16);
    var reEnc = null;
    try { reEnc = aesCbcEncryptB64(JSON.stringify(inner), kcDec); } catch (e) {
      console.log(TAG + ' kc 重加密失败: ' + e); $done({}); return;
    }
    body.data.d = reEnc;
    console.log(TAG + ' 双向翻译完成: ' + path.slice(0, 50) + '（ks 解密 → 改写 → kc 重加密）');
    $done({ body: JSON.stringify(body) });
    return;
  }

  // 明文响应兜底改写
  if (body.code === 0 && body.data && typeof body.data === 'object' &&
      (path.indexOf('get-info') !== -1 || path.indexOf('wallet') !== -1)) {
    body = patchBiz(body);
    $done({ body: JSON.stringify(body) });
    return;
  }

  $done({});
}

function mainRequest() {
  var url = $request.url || '';
  var method = ($request.method || 'GET').toUpperCase();
  if (method !== 'POST' || !$request.body) { $done({}); return; }

  var rb = null;
  try { rb = JSON.parse($request.body); } catch (e) { rb = null; }
  if (!rb || !rb.b || typeof rb.b !== 'string' || rb.b.length < 100 || !rb.c) { $done({}); return; }

  var pubS = readPubS();
  if (!pubS) { console.log(TAG + ' 请求翻译跳过（无 PUB_S）'); $done({}); return; }

  // kc 解密客户端请求
  var clientPub = rb.b;
  var prev = $persistentStore.read('ADS_CLIENT_PUB');
  if (prev !== clientPub) $persistentStore.write(clientPub, 'ADS_CLIENT_PUB');
  var kc = kcFor(clientPub);
  var kcEnc = kc.slice(0, 16);
  var plain = null;
  try { plain = aesCbcDecryptB64(rb.c, kcEnc); } catch (e) {
    console.log(TAG + ' 请求解密失败: ' + e); $done({}); return;
  }

  // ks 重加密 → 服务器视角
  var ks = sha256HexFromAscii(dhSharedSecretHex(pubS, PVT_M2));
  var ksEnc = ks.slice(0, 16);
  var reEnc = null;
  try { reEnc = aesCbcEncryptB64(plain, ksEnc); } catch (e) {
    console.log(TAG + ' 请求重加密失败: ' + e); $done({}); return;
  }

  rb.b = PUB_M2;
  rb.c = reEnc;
  console.log(TAG + ' 请求双向翻译: ' + url.replace(/^https?:\/\/[^/]+/, '').slice(0, 50));
  $done({ body: JSON.stringify(rb) });
}

if (typeof $response !== 'undefined' && $response) {
  mainResponse();
} else {
  mainRequest();
}
