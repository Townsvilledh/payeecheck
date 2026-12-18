// Cryptographic primitives, implemented from their specifications with no
// dependencies, so the exact same code runs in Node and in a browser tab,
// fully offline. Each function is pinned to published test vectors in
// test/crypto.test.mjs. Nothing here handles private keys: the inputs are
// public addresses, and the hashes are only used to verify checksums.

// ---------------------------------------------------------------- SHA-256
// FIPS 180-4. Needed for Base58Check (Bitcoin, TRON, WIF detection).

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
  0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
  0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
  0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
  0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
  0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const rotr32 = (x, n) => (x >>> n) | (x << (32 - n));

export function sha256(bytes) {
  const H = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);
  const bitLen = bytes.length * 8;
  const paddedLen = (((bytes.length + 9 + 63) >> 6) << 6);
  const msg = new Uint8Array(paddedLen);
  msg.set(bytes);
  msg[bytes.length] = 0x80;
  const view = new DataView(msg.buffer);
  // 64-bit big-endian bit length; inputs here are tiny, high word is 0
  // unless the input is >= 512 MiB, which the caller never allows.
  view.setUint32(paddedLen - 4, bitLen >>> 0);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000));

  const w = new Uint32Array(64);
  for (let block = 0; block < paddedLen; block += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(block + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) | 0;
      const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0;
      d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0;
    H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
    H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0;
    H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
  }
  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) outView.setUint32(i * 4, H[i] >>> 0);
  return out;
}

// ------------------------------------------------------------- Keccak-256
// Original Keccak padding (suffix 01), NOT FIPS SHA3-256 (suffix 0110).
// Ethereum's EIP-55 checksum uses Keccak-256; confusing the two is a classic
// way to "validate" every checksummed address as wrong.

const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an,
  0x8000000080008000n, 0x000000000000808bn, 0x0000000080000001n,
  0x8000000080008081n, 0x8000000000008009n, 0x000000000000008an,
  0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n,
  0x8000000000008003n, 0x8000000000008002n, 0x8000000000000080n,
  0x000000000000800an, 0x800000008000000an, 0x8000000080008081n,
  0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
// Rotation offsets r[x][y].
const KECCAK_ROT = [
  [0, 36, 3, 41, 18],
  [1, 44, 10, 45, 2],
  [62, 6, 43, 15, 61],
  [28, 55, 25, 21, 56],
  [27, 20, 39, 8, 14],
];
const MASK64 = (1n << 64n) - 1n;
const rotl64 = (x, n) =>
  n === 0 ? x : ((x << BigInt(n)) | (x >> BigInt(64 - n))) & MASK64;

function keccakF1600(state) {
  for (let round = 0; round < 24; round++) {
    // Theta
    const c = new Array(5);
    for (let x = 0; x < 5; x++) {
      c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
    }
    for (let x = 0; x < 5; x++) {
      const d = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1);
      for (let y = 0; y < 5; y++) state[x + 5 * y] ^= d;
    }
    // Rho and Pi
    const b = new Array(25);
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl64(state[x + 5 * y], KECCAK_ROT[x][y]);
      }
    }
    // Chi
    for (let y = 0; y < 5; y++) {
      for (let x = 0; x < 5; x++) {
        state[x + 5 * y] =
          b[x + 5 * y] ^ (~b[((x + 1) % 5) + 5 * y] & b[((x + 2) % 5) + 5 * y]);
        state[x + 5 * y] &= MASK64;
      }
    }
    // Iota
    state[0] ^= KECCAK_RC[round];
  }
}

export function keccak256(bytes) {
  const rate = 136; // 1088-bit rate for 256-bit output
  const state = new Array(25).fill(0n);
  const padded = new Uint8Array(
    bytes.length + (rate - (bytes.length % rate)),
  );
  padded.set(bytes);
  padded[bytes.length] |= 0x01; // Keccak domain suffix
  padded[padded.length - 1] |= 0x80; // pad10*1 final bit
  for (let block = 0; block < padded.length; block += rate) {
    for (let i = 0; i < rate; i++) {
      const lane = (i / 8) | 0;
      state[lane] ^= BigInt(padded[block + i]) << BigInt((i % 8) * 8);
    }
    keccakF1600(state);
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = Number((state[(i / 8) | 0] >> BigInt((i % 8) * 8)) & 0xffn);
  }
  return out;
}

// ------------------------------------------------------- CRC16-XModem
// Stellar StrKey checksum. Check value: CRC16-XModem("123456789") = 0x31C3.

export function crc16Xmodem(bytes) {
  let crc = 0x0000;
  for (const byte of bytes) {
    crc ^= byte << 8;
    for (let i = 0; i < 8; i++) {
      crc = crc & 0x8000 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
    }
  }
  return crc;
}

// ---------------------------------------------------------------- Base58
// Bitcoin alphabet. Note the deliberate omissions: 0, O, I, l.

export const BASE58_ALPHABET =
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_INDEX = new Map([...BASE58_ALPHABET].map((ch, i) => [ch, i]));

export function base58Decode(str) {
  if (typeof str !== "string" || str.length === 0) return null;
  let leadingZeros = 0;
  while (leadingZeros < str.length && str[leadingZeros] === "1") leadingZeros++;
  // BigInt keeps this exact for any length; callers cap input size first.
  let value = 0n;
  for (const ch of str) {
    const digit = BASE58_INDEX.get(ch);
    if (digit === undefined) return null;
    value = value * 58n + BigInt(digit);
  }
  const body = [];
  while (value > 0n) {
    body.unshift(Number(value & 0xffn));
    value >>= 8n;
  }
  return new Uint8Array([...new Array(leadingZeros).fill(0), ...body]);
}

export function base58Encode(bytes) {
  let leadingZeros = 0;
  while (leadingZeros < bytes.length && bytes[leadingZeros] === 0) leadingZeros++;
  let value = 0n;
  for (const byte of bytes) value = value * 256n + BigInt(byte);
  let out = "";
  while (value > 0n) {
    out = BASE58_ALPHABET[Number(value % 58n)] + out;
    value /= 58n;
  }
  return "1".repeat(leadingZeros) + out;
}

/** Split a Base58Check string into payload, or return null if the
 *  double-SHA256 checksum does not match. */
export function base58CheckDecode(str) {
  const raw = base58Decode(str);
  if (raw === null || raw.length < 5) return null;
  const payload = raw.slice(0, -4);
  const checksum = raw.slice(-4);
  const expected = sha256(sha256(payload)).slice(0, 4);
  for (let i = 0; i < 4; i++) {
    if (checksum[i] !== expected[i]) return null;
  }
  return payload;
}

export function base58CheckEncode(payload) {
  const checksum = sha256(sha256(payload)).slice(0, 4);
  return base58Encode(new Uint8Array([...payload, ...checksum]));
}

// ---------------------------------------------------------------- Base32
// RFC 4648 alphabet, uppercase, no padding — as used by Stellar StrKey.

export const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const BASE32_INDEX = new Map([...BASE32_ALPHABET].map((ch, i) => [ch, i]));

export function base32Decode(str) {
  // Unpadded base32 length mod 8 must be 0, 2, 4, 5 or 7.
  if (![0, 2, 4, 5, 7].includes(str.length % 8)) return null;
  const out = [];
  let buffer = 0;
  let bits = 0;
  for (const ch of str) {
    const digit = BASE32_INDEX.get(ch);
    if (digit === undefined) return null;
    buffer = (buffer << 5) | digit;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((buffer >>> bits) & 0xff);
    }
  }
  // Leftover bits must be zero, otherwise the encoding is non-canonical
  // (two different strings would decode to the same bytes).
  if (bits > 0 && (buffer & ((1 << bits) - 1)) !== 0) return null;
  return new Uint8Array(out);
}

export function base32Encode(bytes) {
  let out = "";
  let buffer = 0;
  let bits = 0;
  for (const byte of bytes) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += BASE32_ALPHABET[(buffer >>> bits) & 0x1f];
    }
  }
  if (bits > 0) out += BASE32_ALPHABET[(buffer << (5 - bits)) & 0x1f];
  return out;
}

// ------------------------------------------------------- Bech32 / Bech32m
// BIP-173 and BIP-350. The two encodings differ only in the checksum
// constant; mixing them up (v0 program with bech32m, taproot with bech32)
// is invalid and must be caught, which the caller does.

export const BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_INDEX = new Map([...BECH32_CHARSET].map((ch, i) => [ch, i]));
export const BECH32_CONST = 1;
export const BECH32M_CONST = 0x2bc830a3;

function bech32Polymod(values) {
  const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) {
      if ((top >>> i) & 1) chk ^= GEN[i];
    }
  }
  return chk >>> 0;
}

function hrpExpand(hrp) {
  const out = [];
  for (const ch of hrp) out.push(ch.charCodeAt(0) >> 5);
  out.push(0);
  for (const ch of hrp) out.push(ch.charCodeAt(0) & 31);
  return out;
}

/**
 * Decode a bech32/bech32m string.
 * Returns { hrp, data (5-bit values, checksum stripped), encoding }
 * or { error: <code> } — never throws on hostile input.
 */
export function bech32Decode(str) {
  if (typeof str !== "string" || str.length < 8) return { error: "too_short" };
  if (str.length > 90) return { error: "too_long" }; // BIP-173 limit
  const hasLower = /[a-z]/.test(str);
  const hasUpper = /[A-Z]/.test(str);
  if (hasLower && hasUpper) return { error: "mixed_case" };
  const lower = str.toLowerCase();
  const sep = lower.lastIndexOf("1");
  if (sep < 1) return { error: "missing_separator" };
  if (sep + 7 > lower.length) return { error: "checksum_too_short" };
  const hrp = lower.slice(0, sep);
  for (const ch of hrp) {
    const code = ch.charCodeAt(0);
    if (code < 33 || code > 126) return { error: "hrp_out_of_range" };
  }
  const data = [];
  for (const ch of lower.slice(sep + 1)) {
    const digit = BECH32_INDEX.get(ch);
    if (digit === undefined) return { error: "invalid_character" };
    data.push(digit);
  }
  const polymod = bech32Polymod([...hrpExpand(hrp), ...data]);
  let encoding = null;
  if (polymod === BECH32_CONST) encoding = "bech32";
  else if (polymod === BECH32M_CONST) encoding = "bech32m";
  else return { error: "checksum_mismatch" };
  return { hrp, data: data.slice(0, -6), encoding, wasUppercase: hasUpper };
}

export function bech32Encode(hrp, data5, encoding = "bech32") {
  const constValue = encoding === "bech32m" ? BECH32M_CONST : BECH32_CONST;
  const values = [...hrpExpand(hrp), ...data5, 0, 0, 0, 0, 0, 0];
  const polymod = bech32Polymod(values) ^ constValue;
  const checksum = [];
  for (let i = 0; i < 6; i++) checksum.push((polymod >>> (5 * (5 - i))) & 31);
  return (
    hrp + "1" + [...data5, ...checksum].map((d) => BECH32_CHARSET[d]).join("")
  );
}

/** Regroup bit widths (BIP-173 reference algorithm). With pad=false any
 *  non-zero or over-long padding is rejected, as segwit requires. */
export function convertBits(data, fromBits, toBits, pad) {
  let acc = 0;
  let bits = 0;
  const out = [];
  const maxv = (1 << toBits) - 1;
  for (const value of data) {
    if (value < 0 || value >> fromBits !== 0) return null;
    acc = (acc << fromBits) | value;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      out.push((acc >>> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) out.push((acc << (toBits - bits)) & maxv);
  } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv) !== 0) {
    return null;
  }
  return out;
}

// ------------------------------------------------------------------ misc

export function bytesToHex(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function utf8(str) {
  return new TextEncoder().encode(str);
}
