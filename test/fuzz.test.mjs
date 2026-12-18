// Property / fuzz tests with a seeded PRNG: deterministic on every run,
// no flakiness, and any failure reproduces from the seed alone.
import { test } from "node:test";
import assert from "node:assert/strict";
import { check, compareDestinations } from "../src/payeecheck.js";
import { base58Decode, base58Encode } from "../src/crypto.js";

function mulberry32(seed) {
  return function () {
    seed |= 0;
    seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const STATUSES = new Set(["valid", "valid_with_warnings", "ambiguous", "invalid"]);

function assertVerdictShape(v, input) {
  assert.ok(STATUSES.has(v.status), `status for ${JSON.stringify(input)}`);
  assert.ok(Array.isArray(v.findings));
  for (const f of v.findings) {
    assert.equal(typeof f.code, "string");
    assert.ok(["error", "warning", "info"].includes(f.severity));
    assert.equal(typeof f.message, "string");
  }
  if (v.status === "invalid") assert.equal(v.normalized, null);
  // Verdict must survive JSON round-trip (CLI --json, web page, logging).
  assert.deepEqual(JSON.parse(JSON.stringify(v)), v);
}

test("fuzz: random strings from hostile alphabets never throw", () => {
  const rand = mulberry32(0xc0ffee);
  const alphabets = [
    "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz",
    "qpzry9x8gf2tvdw0s3jn54khce6mua7l",
    "0123456789abcdefxABCDEF",
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
    "bitcoin:ethereum:solana:?&=#%/@.-_",
    "abcXYZ019 \t\n\u200b\u202e\u0430\uff10\u00a0\"'`",
  ];
  for (let i = 0; i < 20000; i++) {
    const alphabet = alphabets[(rand() * alphabets.length) | 0];
    const length = (rand() * 90) | 0;
    let s = "";
    for (let j = 0; j < length; j++) {
      s += alphabet[(rand() * alphabet.length) | 0];
    }
    assertVerdictShape(check(s), s);
  }
});

test("fuzz: arbitrary unicode code points never throw", () => {
  const rand = mulberry32(0xbadc0de);
  for (let i = 0; i < 5000; i++) {
    const length = (rand() * 60) | 0;
    let s = "";
    for (let j = 0; j < length; j++) {
      s += String.fromCodePoint((rand() * 0x2fff) | 0);
    }
    assertVerdictShape(check(s), s);
  }
});

test("property: single-character mutation of a checksummed address is invalid", () => {
  const rand = mulberry32(0x5eed);
  const cases = [
    ["1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
     "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"],
    ["TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
     "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"],
    ["bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
     "qpzry9x8gf2tvdw0s3jn54khce6mua7l"],
  ];
  for (const [address, alphabet] of cases) {
    for (let i = 0; i < 400; i++) {
      const pos = 1 + ((rand() * (address.length - 1)) | 0);
      let replacement = alphabet[(rand() * alphabet.length) | 0];
      if (replacement === address[pos]) continue;
      const mutated = address.slice(0, pos) + replacement + address.slice(pos + 1);
      const v = check(mutated);
      assert.equal(v.status, "invalid",
        `${address} mutated at ${pos} to ${mutated} gave ${v.status}`);
    }
  }
});

test("property: Base58 encode/decode round-trips random payloads", () => {
  const rand = mulberry32(0xba5e58);
  for (let i = 0; i < 1000; i++) {
    const length = 1 + ((rand() * 40) | 0);
    const bytes = new Uint8Array(length);
    for (let j = 0; j < length; j++) bytes[j] = (rand() * 256) | 0;
    assert.deepEqual(base58Decode(base58Encode(bytes)), bytes);
  }
});

test("property: compareDestinations is reflexive and symmetric on status class", () => {
  const rand = mulberry32(0xc11b);
  const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  for (let i = 0; i < 1000; i++) {
    let s = "";
    for (let j = 0; j < 34; j++) s += alphabet[(rand() * alphabet.length) | 0];
    assert.equal(compareDestinations(s, s).status, "identical");
    const t = s.slice(0, 10) + "ZZZZZZ" + s.slice(16);
    const forward = compareDestinations(s, t).status;
    const backward = compareDestinations(t, s).status;
    assert.equal(forward, backward);
  }
});

test("fuzz: oversized inputs are rejected by length, fast", () => {
  for (const n of [4097, 100000, 1000000]) {
    const v = check("1".repeat(n));
    assert.equal(v.status, "invalid");
    assert.equal(v.findings[0].code, "input_oversized");
  }
});
