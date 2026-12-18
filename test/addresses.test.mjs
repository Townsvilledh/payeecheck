import { test } from "node:test";
import assert from "node:assert/strict";
import { check } from "../src/payeecheck.js";
import {
  base32Encode, base58CheckEncode, base58Encode, bech32Encode,
  bytesToHex, convertBits, crc16Xmodem,
} from "../src/crypto.js";

const codes = (v) => v.findings.map((f) => f.code);

function stellarStrKey(versionByte, body = new Uint8Array(32).fill(7)) {
  const payload = new Uint8Array([versionByte, ...body]);
  const crc = crc16Xmodem(payload);
  return base32Encode(new Uint8Array([...payload, crc & 0xff, crc >> 8]));
}

test("Bitcoin legacy P2PKH and P2SH verify; one wrong character fails", () => {
  const p2pkh = check("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa");
  assert.equal(p2pkh.status, "valid");
  assert.equal(p2pkh.addressType, "p2pkh");
  assert.equal(check("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy").addressType, "p2sh");
  const typo = check("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb");
  assert.equal(typo.status, "invalid");
  assert.ok(codes(typo).includes("base58check_checksum_failed"));
  assert.equal(typo.normalized, null);
});

test("Bitcoin testnet is valid but named, and network expectation bites", () => {
  const testnet = base58CheckEncode(new Uint8Array([0x6f, ...new Uint8Array(20).fill(3)]));
  const v = check(testnet);
  assert.equal(v.network, "testnet");
  assert.equal(v.status, "valid_with_warnings");
  assert.equal(check(testnet, { expectNetwork: "mainnet" }).status, "invalid");
  assert.ok(codes(check(testnet, { expectNetwork: "mainnet" })).includes("network_mismatch"));
});

test("Segwit v0 P2WPKH, uppercase form, mixed case, wrong encoding pairing", () => {
  assert.equal(check("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").addressType, "p2wpkh");
  const upper = check("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4");
  assert.equal(upper.status, "valid");
  assert.equal(upper.normalized, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
  assert.equal(check("bC1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").status, "invalid");
  // BIP-350: v1 program with a bech32 (not bech32m) checksum is invalid.
  const wrongPairing = check(
    "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7k7grplx");
  assert.equal(wrongPairing.status, "invalid");
  assert.ok(codes(wrongPairing).includes("segwit_wrong_encoding"));
  // The bech32m twin is encoding-valid but a 40-byte v1 program is not Taproot.
  const nonTaproot = check(
    "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y");
  assert.equal(nonTaproot.status, "valid_with_warnings");
  assert.ok(codes(nonTaproot).includes("segwit_v1_not_taproot"));
});

test("Taproot P2TR constructed from a 32-byte program", () => {
  const program = new Uint8Array(32).fill(0xab);
  const addr = bech32Encode("bc", [1, ...convertBits(program, 8, 5, true)], "bech32m");
  const v = check(addr);
  assert.equal(v.status, "valid");
  assert.equal(v.addressType, "p2tr");
});

test("Unknown bech32 HRP with valid checksum is ambiguous, not guessed", () => {
  const addr = bech32Encode("xyz", [0, ...convertBits(new Uint8Array(20).fill(1), 8, 5, true)]);
  const v = check(addr);
  assert.equal(v.status, "ambiguous");
  assert.ok(codes(v).includes("unknown_bech32_network"));
});

test("EIP-55 spec vectors: checksummed, all-upper, all-lower", () => {
  for (const addr of [
    "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
    "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
    "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
    "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
    "0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe",
  ]) {
    const v = check(addr);
    assert.equal(v.status, "valid", addr);
    assert.equal(v.checksum, "verified");
  }
  for (const addr of [
    "0x52908400098527886E0F7030069857D2E4169EE7", // all caps (EIP-55)
    "0x8617e340b3d01fa5f11f306f4090fd50e238070d", // all lower (EIP-55)
  ]) {
    const v = check(addr);
    assert.equal(v.status, "valid_with_warnings", addr);
    assert.ok(codes(v).includes("evm_unchecksummed"));
  }
  // One case flipped in a checksummed address breaks the checksum.
  const flipped = check("0xde0b295669a9FD93d5F28D9Ec85E40f4cb697BAe");
  assert.equal(flipped.status, "invalid");
  assert.ok(codes(flipped).includes("eip55_checksum_failed"));
});

test("EVM length, hex, zero address, missing prefix, family expectation", () => {
  assert.equal(check("0x1234").status, "invalid");
  assert.ok(codes(check("0xZZ0B295669a9FD93d5F28D9Ec85E40f4cb697BAe"))
    .includes("invalid_hex_characters"));
  const zero = check("0x0000000000000000000000000000000000000000");
  assert.ok(codes(zero).includes("zero_address"));
  const bare = check("de0b295669a9fd93d5f28d9ec85e40f4cb697bae");
  assert.equal(bare.status, "ambiguous");
  assert.ok(codes(bare).includes("missing_0x_prefix"));
  assert.equal(
    check("0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe", { expectFamily: "bitcoin" }).status,
    "invalid");
});

test("TRON Base58Check and hex form; checksum typo named as TRON", () => {
  const v = check("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t");
  assert.equal(v.status, "valid");
  assert.equal(v.family, "tron");
  const typo = check("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6u");
  assert.equal(typo.status, "invalid");
  assert.equal(typo.family, "tron");
  // Hex form of the same account normalises back to Base58Check.
  const payloadHex = "41" + "00".repeat(20);
  const hexForm = check(payloadHex);
  assert.equal(hexForm.family, "tron");
  assert.equal(hexForm.status, "valid_with_warnings");
  assert.equal(check(hexForm.normalized).status, "valid");
});

test("Solana 32-byte Base58 is valid-with-warning (no checksum exists)", () => {
  const v = check("11111111111111111111111111111111");
  assert.equal(v.family, "solana");
  assert.equal(v.status, "valid_with_warnings");
  assert.ok(codes(v).includes("solana_no_checksum"));
  const generated = base58Encode(new Uint8Array(32).map((_, i) => i * 7 % 256));
  assert.equal(check(generated).family, "solana");
  // 31 bytes is not Solana and matches nothing else.
  const short = base58Encode(new Uint8Array(31).fill(9));
  assert.equal(check(short).status, "invalid");
});

test("Stellar account, contract, muxed, secret seed, non-destination, typo", () => {
  const account = stellarStrKey(48);
  assert.equal(account.length, 56);
  assert.ok(account.startsWith("G"));
  assert.equal(check(account).status, "valid");
  assert.equal(check(stellarStrKey(16)).addressType, "contract");
  const muxed = stellarStrKey(96, new Uint8Array(40).fill(5));
  assert.equal(muxed.length, 69);
  assert.equal(check(muxed).addressType, "muxed-account");

  const seed = stellarStrKey(144);
  const seedVerdict = check(seed);
  assert.equal(seedVerdict.status, "invalid");
  assert.ok(codes(seedVerdict).includes("secret_detected"));
  assert.equal(seedVerdict.normalized, null);
  assert.ok(!JSON.stringify(seedVerdict).includes(seed),
    "verdict must never echo a secret");

  assert.equal(check(stellarStrKey(152)).status, "invalid"); // pre-auth tx
  const typo = account.slice(0, 55) + (account[55] === "A" ? "B" : "A");
  const typoVerdict = check(typo);
  assert.equal(typoVerdict.status, "invalid");
  assert.ok(codes(typoVerdict).includes("stellar_checksum_failed"));
  assert.equal(check(account.toLowerCase()).status, "invalid");
});

test("WIF private key is detected as a secret and never echoed", () => {
  const wif = base58CheckEncode(new Uint8Array([0x80, ...new Uint8Array(32).fill(0x11), 0x01]));
  const v = check(wif);
  assert.equal(v.status, "invalid");
  assert.ok(codes(v).includes("secret_detected"));
  assert.ok(!JSON.stringify(v).includes(wif));
});

test("Unknown Base58Check version is ambiguous with a candidate", () => {
  const addr = base58CheckEncode(new Uint8Array([0x1e, ...new Uint8Array(20).fill(4)]));
  const v = check(addr);
  assert.equal(v.status, "ambiguous");
  assert.equal(v.candidates[0].family, "unknown-base58check");
});

test("64 hex is a hash or private key, never a destination", () => {
  const v = check("ab".repeat(32));
  assert.equal(v.status, "invalid");
  assert.ok(codes(v).includes("possible_hash_or_private_key"));
  assert.equal(v.normalized, null);
});

test("Base58 confusion glyphs are named", () => {
  const v = check("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfN0");
  assert.equal(v.status, "invalid");
  assert.ok(codes(v).includes("invalid_base58_characters"));
});

test("bytesToHex sanity for payload assertions", () => {
  assert.equal(bytesToHex(new Uint8Array([0, 255, 16])), "00ff10");
});
