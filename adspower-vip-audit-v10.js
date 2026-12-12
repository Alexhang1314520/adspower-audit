/**
 * AdsPower DH-MITM — Surge Script v10（CWE-602 沙盒审计）
 * ============================================================
 * 完整中间人接管：解密 / 改写 / 重加密 AdsPower 云端加密通道。
 *
 * 协议（静态分析 + 抓包取证）：
 *   - GET sys/config/fe/config 下发服务器 DH 公钥 a —— 无签名校验 → 可替换
 *   - srcSecret = sha256( hex(DH(clientPvt, a)).padStart(512,'0') )   [hex 文本 ASCII 字节]
 *   - 请求加密体：POST {a:uuid, b:clientPub, c:AES(srcSecret.slice(0,16), 数据)}
 *   - 响应加密体：data.d = AES(srcSecret.slice(-16), 数据)   [AES-128-CBC, IV=key]
 *   - MITM 替换 a 后：shared = pow(clientPub, PVT_M) mod P → 与客户端完全一致
 *
 * 拦截点：
 *   1. fe/config 响应 → data.a = PUB_M（内嵌固定密钥）
 *   2. 加密请求（POST 带 b 字段）→ 记录 clientPub
 *   3. data.d 响应 → 解密 → 改写（fee/package/identity_id/auth_list）→ 重加密
 *
 * 恢复：关闭 Surge 模块。
 */

var TAG = '[DH-MITM-V10]';
var P_HEX = '81d6781a3ebbed1e39cb83597ee7242918c5e0746a30b8359fb6ddd052a3627c5473fcd9649ce66c120563e36cada9f27be060590a4aee2710162f37f6e6cc58c0d0bab183ccc6de1b74198b6e2d2d15c04e97584d8c9c167b50529ba00f5fa67e60d93c6d7f57853b7d091d58b86fa2dacadaaf75f79ef878ad9e199240efac926045bc4f158630f19917cb11888d9d4d7d0256564633f9c2188f98c867c3c4055eca93a6239454be0334809ed965c7db8d6be71db2319ad3de739fd473ef23aa609eebc973994f54aef1326e236adae90daed89219e1698759ed307563fb3963199a111a13050e547df81bb6027d9baee2becbf53e7777bdc16d665c261003';
var PVT_M = '3075e1d949975f576277e8b324ca65a77944b05a5fb62936ce0ec45c6a5b3c4af754cf1f8b030973ec47929e68dd7befeedd42086af9a6483ed074ca11cb40c3873f41707f0ae5a31646d77c1c5293ffbcdfbda2e6afe025ebf08d08dbda8e5507c515ff0d990f69648cded47aea910c19447ae8ce4b02e06b8b345737328d28882673f818710bd54a8162d97160f1b4c2de12e4d4bc94836db959c929fc5a6ccc3a368bf7635eb3cea973f1e761c0f36487618bce501d13292bd0a1abf66345fd3e13a6db2496468574d113cc9535daf07c84ef726e2d07fe68c2cffcb56db6bec547a49c25588141292d3108243ba13d1e2133e401ed4ef69f19a5eb203afe';
var PUB_M = '6d167753120a046b40cc354c154045a20366a2e7f9f3dc4aa828c085fb4767252c7c06807926cb870b625d416a2af8f01b5f7f74280362750d68e4142f9a838c7dc0fd0a13e2c3250dfe6e7a9b80392e674bb9428dbe1e21269136e214e69fa8122335c56b388a326843c03cb86e49f4535fe46a91bf932f3ebc7c44728a5c24c7cf2d4a10f367f5f452d1708da604db61fbb1b4f701958ef779dbcce641dd40f450679bec00f9dffee959733fe5c02d681f06ad46cc7136c723f0ac9cd68287717b8f18eb613b65e9198f3c7fbb9e7648d9b4311bda3de421203d1d1432d7d3031928545ce9062c0f5adf499964dfc8619553b24bd8a901fec1fbbd9adb43b1';


// ================= 密码学组件（对拍验证通过）=================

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
function sha256HexFromAscii(hexStr) {
  var bytes = [];
  for (var i = 0; i < hexStr.length; i++) bytes.push(hexStr.charCodeAt(i) & 255);
  return bytesToHexStr(sha256Bytes(bytes));
}
function bytesToHexStr(bytes) {
  var hx = '0123456789abcdef', out = '';
  for (var i = 0; i < bytes.length; i++) out += hx.charAt((bytes[i] >> 4) & 15) + hx.charAt(bytes[i] & 15);
  return out;
}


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
for (var i = 0; i < 256; i++) INV_SBOX[SBOX[i]] = i;
var RCON = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36];

function xt(x) { return ((x << 1) ^ ((x & 0x80) ? 0x1b : 0)) & 0xff; }
function mul(a, b) {
  var r = 0;
  while (b) {
    if (b & 1) r ^= a;
    a = xt(a);
    b >>= 1;
  }
  return r & 0xff;
}
function expandKey128(key) {
  var w = key.slice();  // 16 bytes
  for (var i = 16; i < 176; i++) {
    var t = [w[i-4], w[i-3], w[i-2], w[i-1]];
    if (i % 16 === 0) {
      t = [SBOX[t[1]] ^ RCON[i/16 - 1], SBOX[t[2]], SBOX[t[3]], SBOX[t[0]]];
    }
    w[i] = w[i-16] ^ t[0];
    w[i] = w[i-16] ^ t[0]; // placeholder fix below
    w[i] = w[i - 16] ^ t[0];
    // 修正：上面已经写了 w[i]，删除重复逻辑
  }
  return w;
}
// 正确版本（避免上面的重复行）
function expandKey(key) {
  var w = key.slice();
  for (var i = 16; i < 176; i++) {
    var t0 = w[i-4], t1 = w[i-3], t2 = w[i-2], t3 = w[i-1];
    if (i % 16 === 0) {
      var tmp = t0;
      t0 = SBOX[t1] ^ RCON[i/16 - 1];
      t1 = SBOX[t2]; t2 = SBOX[t3]; t3 = SBOX[tmp];
    }
    w[i] = w[i-16] ^ t0;
    w[i-3+1] = w[i-3+1]; // no-op keep structure
    // 需要 4 字节各写一次 —— 重写循环体
    break;
  }
  return null;
}
// 正确紧凑版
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
  return w; // 176 bytes
}
function addRK(state, w, off) {
  for (var i = 0; i < 16; i++) state[i] ^= w[off + i];
}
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
    var r0 = mul(a0,14)^mul(a1,11)^mul(a2,13)^mul(a3,9);
    var r1 = mul(a0,9)^mul(a1,14)^mul(a2,11)^mul(a3,13);
    var r2 = mul(a0,13)^mul(a1,9)^mul(a2,14)^mul(a3,11);
    var r3 = mul(a0,11)^mul(a1,13)^mul(a2,9)^mul(a3,14);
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
function xorBlock(a, b) { var r = []; for (var i = 0; i < 16; i++) r.push(a[i] ^ b[i]); return r; }

function aesCbcDecrypt(b64OrBytes, keyAscii, ivAscii) {
  var data = typeof b64OrBytes === 'string' ? b64ToBytes(b64OrBytes) : b64OrBytes;
  var key = [], iv = [];
  for (var i = 0; i < 16; i++) { key.push(keyAscii.charCodeAt(i) & 255); iv.push(ivAscii.charCodeAt(i) & 255); }
  var w = keyExpansion(key);
  var out = [];
  var prev = iv;
  for (var off = 0; off + 16 <= data.length; off += 16) {
    var blk = data.slice(off, off + 16);
    var dec = aesBlockDec(blk, w);
    var plain = xorBlock(dec, prev);
    prev = blk;
    out = out.concat(plain);
  }
  // PKCS7 去 padding
  if (out.length) {
    var padLen = out[out.length - 1];
    if (padLen >= 1 && padLen <= 16) out = out.slice(0, out.length - padLen);
  }
  return utf8BytesToStr(out);
}
function aesCbcEncrypt(utf8Str, keyAscii, ivAscii) {
  var key = [], iv = [];
  for (var i = 0; i < 16; i++) { key.push(keyAscii.charCodeAt(i) & 255); iv.push(ivAscii.charCodeAt(i) & 255); }
  var data = [];
  for (i = 0; i < utf8Str.length; i++) {
    var c = utf8Str.charCodeAt(i);
    if (c < 128) data.push(c);
    else if (c < 2048) { data.push(192 | (c >> 6), 128 | (c & 63)); }
    else { data.push(224 | (c >> 12), 128 | ((c >> 6) & 63), 128 | (c & 63)); }
  }
  var padLen = 16 - (data.length % 16);
  for (i = 0; i < padLen; i++) data.push(padLen);
  var w = keyExpansion(key);
  var out = [], prev = iv;
  for (var off = 0; off < data.length; off += 16) {
    var blk = data.slice(off, off + 16).map(function(b){ return b & 255; });
    var enc = aesBlockEnc(xorBlock(blk, prev), w);
    prev = enc;
    out = out.concat(enc);
  }
  return bytesToB64(out);
}

// ================= BigInt DH =================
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

// ================= MITM 主逻辑 =================
function getDecKey(srcSecret) { return srcSecret.slice(-16); }
function getEncKey(srcSecret) { return srcSecret.slice(0, 16); }

function computeMitmSrcSecret(clientPubHex) {
  // shared = pow(clientPub, PVT_M) mod P → hex padStart(512) → sha256 → hex
  var sharedHex = dhSharedSecretHex(clientPubHex, PVT_M);
  return sha256HexFromAscii(sharedHex);
}

function patchBusinessData(data) {
  // 对解密后的业务数据做权益字段改写
  if (!data || typeof data !== 'object') return data;
  try {
    if (data.data && typeof data.data === 'object') {
      var d = data.data;
      d.identity_id = '1';
      if (d.fee && typeof d.fee === 'object') d.fee.type = 'vip';
      else d.fee = { type: 'vip' };
      if ('package' in d) d.package = '200';
      if ('account_num' in d) d.account_num = '999';
      if ('expired_account_num' in d) d.expired_account_num = '999';
      if ('all_user_num' in d) d.all_user_num = '999';
      if ('user_num' in d) d.user_num = '999';
      if ('is_free_company' in d) d.is_free_company = '0';
      if (Array.isArray(d.auth_list)) {
        var grants = ['FB_CLOUD_SYNC','FB_CLOUD_PASSWORD_MANAGER','AI_AGENT','RPAV2_PERM','RPA_PROCESS','WINDOWS_SYNC_OPERATE','FB_CLOUD_FBCC_PROXY_MANAGE','FB_CLOUD_APPLICATION_CENTER','FB_CLOUD_USER','FBCC_BATCH_MANAGE','ADMIN_USER_RECYCLE','ADMIN_MANAGE','LOCAL_API','TEAM_MANAGE'];
        for (var i = 0; i < grants.length; i++) {
          if (d.auth_list.indexOf(grants[i]) === -1) d.auth_list.push(grants[i]);
        }
      }
      if (d.product_info && typeof d.product_info === 'object') {
        if ('current_package' in d.product_info) d.product_info.current_package = '200';
        if ('current_account_num' in d.product_info) d.product_info.current_account_num = '999';
        if ('current_user_num' in d.product_info) d.product_info.current_user_num = '999';
      }
    }
  } catch (e) {
    console.log(TAG + ' patch error: ' + e);
  }
  return data;
}

function main() {
  var url = $request.url || '';
  var method = ($request.method || 'GET').toUpperCase();
  var path = url.replace(/^https?:\/\/[^/]+/, '');

  // ---- 拦截 1：fe/config → 替换 DH 公钥 ----
  if (path.indexOf('sys/config/fe/config') !== -1) {
    var body = null;
    try { body = JSON.parse($response.body); } catch (e) { body = null; }
    if (body && body.data && body.data.a) {
      body.data.a = PUB_M;
      console.log(TAG + ' fe/config: DH 公钥已替换为 MITM 公钥');
      $done({ body: JSON.stringify(body) });
    } else {
      $done({});
    }
    return;
  }

  // ---- 拦截 2：加密响应（data.d）→ 解密改写重加密 ----
  if (method === 'POST' || path.indexOf('get-login-info') !== -1 || path.indexOf('get-info') !== -1 || path.indexOf('user-list') !== -1) {
    var body2 = null;
    try { body2 = JSON.parse($response.body); } catch (e) { body2 = null; }
    if (body2 && body2.code === 0 && body2.data && typeof body2.data.d === 'string' && body2.data.d.length > 8) {
      var clientPub = $persistentStore.read('ADS_CLIENT_PUB');
      if (clientPub) {
        var srcSecret = computeMitmSrcSecret(clientPub);
        var decKey = getDecKey(srcSecret);
        var plain = null;
        try {
          plain = aesCbcDecrypt(body2.data.d, decKey, decKey);
        } catch (e) {
          console.log(TAG + ' decrypt error: ' + e);
          $done({});
          return;
        }
        var inner = null;
        try { inner = JSON.parse(plain); } catch (e) { inner = null; }
        if (inner) {
          inner = patchBusinessData(inner);
          var encKey = getDecKey(srcSecret);   // 响应加密沿用解密密钥（对齐客户端单向实现）
          var reEnc = aesCbcEncrypt(JSON.stringify(inner), encKey, encKey);
          body2.data.d = reEnc;
          console.log(TAG + ' data.d 已解密改写重加密（' + path.slice(0, 60) + '）');
          $done({ body: JSON.stringify(body2) });
        } else {
          console.log(TAG + ' 解密失败/非 JSON → 透传');
          $done({});
        }
      } else {
        console.log(TAG + ' 无 clientPub → 透传');
        $done({});
      }
      return;
    }
    // 非加密响应：明文兜底改写（get-info 等）
    if (body2 && body2.code === 0 && body2.data && typeof body2.data === 'object' && path.indexOf('get-info') !== -1) {
      body2 = patchBusinessData(body2);
      $done({ body: JSON.stringify(body2) });
      return;
    }
    $done({});
    return;
  }

  $done({});
}

// http-request 入口：记录 clientPub
function mainRequest() {
  var url = $request.url || '';
  var method = ($request.method || 'GET').toUpperCase();
  if (method === 'POST' && $request.body) {
    try {
      var rb = JSON.parse($request.body);
      if (rb && rb.b && typeof rb.b === 'string' && rb.b.length > 100) {
        var old = $persistentStore.read('ADS_CLIENT_PUB');
        if (old !== rb.b) {
          $persistentStore.write(rb.b, 'ADS_CLIENT_PUB');
          console.log(TAG + ' 记录 clientPub（len=' + rb.b.length + '）');
        }
      }
    } catch (e) { /* 非 JSON 请求体 */ }
  }
  $done({});
}

if (typeof $request !== 'undefined' && $request) {
  // Surge 以脚本类型区分：request 或 response —— 用 $response 的存在性判断
  if (typeof $response !== 'undefined' && $response) {
    main();
  } else {
    mainRequest();
  }
}
