// Primitives pinned to published test vectors, so a regression in the
// hand-rolled hashes/encodings fails here before it can misjudge an address.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  base32Decode, base32Encode, base58CheckDecode, base58CheckEncode,
  base58Decode, base58Encode, bech32Decode, bech32Encode, bytesToHex,
  convertBits, crc16Xmodem, keccak256, sha256, utf8,
} from "../src/crypto.js";

test("SHA-256 FIPS 180-4 vectors", () => {
  assert.equal(bytesToHex(sha256(utf8(""))),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  assert.equal(bytesToHex(sha256(utf8("abc"))),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  assert.equal(
    bytesToHex(sha256(utf8("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"))),
    "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
});

test("Keccak-256 vectors (original Keccak padding, not SHA3-256)", () => {
  assert.equal(bytesToHex(keccak256(utf8(""))),
    "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
  assert.equal(bytesToHex(keccak256(utf8("abc"))),
    "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45");
  // SHA3-256("") would be a7ffc6f8...; guard against ever "fixing" to it.
  assert.notEqual(bytesToHex(keccak256(utf8(""))),
    "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
});

test("CRC16-XModem check value", () => {
  assert.equal(crc16Xmodem(utf8("123456789")), 0x31c3);
  assert.equal(crc16Xmodem(new Uint8Array()), 0);
});

test("Base58 round-trip and alphabet strictness", () => {
  assert.equal(base58Encode(utf8("hello world")), "StV1DL6CwTryKyV");
  assert.deepEqual(base58Decode("StV1DL6CwTryKyV"), utf8("hello world"));
  assert.deepEqual(base58Decode("1111"), new Uint8Array([0, 0, 0, 0]));
  assert.equal(base58Decode("0"), null); // excluded glyph
  assert.equal(base58Decode("O"), null);
  assert.equal(base58Decode("I"), null);
  assert.equal(base58Decode("l"), null);
  assert.equal(base58Decode(""), null);
});

test("Base58Check verifies the genesis address payload", () => {
  const payload = base58CheckDecode("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa");
  assert.equal(bytesToHex(payload),
    "0062e907b15cbf27d5425399ebf6f0fb50ebb88f18");
  assert.equal(base58CheckDecode("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb"), null);
  assert.equal(base58CheckEncode(payload), "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa");
});

test("Base32 RFC 4648 vectors, unpadded, canonical only", () => {
  assert.equal(base32Encode(utf8("foobar")), "MZXW6YTBOI");
  assert.deepEqual(base32Decode("MZXW6YTBOI"), utf8("foobar"));
  assert.deepEqual(base32Decode("MY"), utf8("f"));
  assert.equal(base32Decode("MZ"), null); // non-zero padding bits
  assert.equal(base32Decode("MZXW6YTBOI="), null); // padding not accepted
  assert.equal(base32Decode("mzxw6ytboi"), null); // lowercase not accepted
});

test("Bech32 BIP-173 valid and invalid strings", () => {
  const ok = bech32Decode("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
  assert.equal(ok.hrp, "bc");
  assert.equal(ok.encoding, "bech32");
  assert.equal(ok.data[0], 0);
  const upper = bech32Decode("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4");
  assert.equal(upper.encoding, "bech32");
  assert.equal(upper.wasUppercase, true);
  // BIP-173 invalid examples / checksum mutation / mixed case
  for (const bad of [
    "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5",
    "bC1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
    "pzry9x0s0muk",
    "1pzry9x0s0muk",
    "x1b4n0q5v",
    "li1dgmt3",
    "A1G7SGD8",
    "10a06t8",
    "1qzzfhee",
  ]) {
    assert.ok(bech32Decode(bad).error, `expected error for ${bad}`);
  }
});

test("Bech32m BIP-350 pair: same payload, different checksum constant", () => {
  const m = bech32Decode(
    "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y");
  assert.equal(m.encoding, "bech32m");
  const plain = bech32Decode(
    "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7k7grplx");
  assert.equal(plain.encoding, "bech32");
  assert.deepEqual(m.data, plain.data);
  assert.equal(bech32Encode(m.hrp, m.data, "bech32m"),
    "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y");
});

test("convertBits rejects non-zero padding when pad=false", () => {
  assert.deepEqual(convertBits([0xff], 8, 5, true), [31, 28]);
  assert.deepEqual(convertBits([31, 28], 5, 8, false), [0xff]);
  assert.equal(convertBits([31, 29], 5, 8, false), null);
  assert.equal(convertBits([32], 5, 8, false), null);
});
