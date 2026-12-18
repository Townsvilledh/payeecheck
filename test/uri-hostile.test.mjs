import { test } from "node:test";
import assert from "node:assert/strict";
import {
  check, compareDestinations, parseDecimalAmount, parseWeiAmount,
} from "../src/payeecheck.js";

const codes = (v) => v.findings.map((f) => f.code);
const BTC = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
const EVM = "0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe";
const SOL = "11111111111111111111111111111111";

test("BIP-21 amount is exact to the satoshi", () => {
  const v = check(`bitcoin:${BTC}?amount=0.00000001&label=invoice%2042`);
  assert.equal(v.status, "valid");
  assert.equal(v.amount.minorUnits, "1");
  assert.equal(v.amount.decimal, "0.00000001");
  assert.equal(check(`bitcoin:${BTC}?amount=21000000`).status, "valid");
});

test("BIP-21 rejects rounding, exponents, signs, duplicates, req- params", () => {
  for (const [uri, code] of [
    [`bitcoin:${BTC}?amount=0.000000001`, "amount_too_precise"],
    [`bitcoin:${BTC}?amount=1e-3`, "amount_exponent_not_allowed"],
    [`bitcoin:${BTC}?amount=-1`, "amount_signed"],
    [`bitcoin:${BTC}?amount=1,000`, "amount_grouping_separator"],
    [`bitcoin:${BTC}?amount=.5`, "amount_malformed"],
    [`bitcoin:${BTC}?amount=1.`, "amount_malformed"],
    [`bitcoin:${BTC}?amount=21000001`, "amount_exceeds_maximum"],
    [`bitcoin:${BTC}?amount=1&amount=2`, "uri_duplicate_parameter"],
    [`bitcoin:${BTC}?req-foo=bar`, "uri_unknown_required_parameter"],
    [`bitcoin:${BTC}?amount=%zz`, "uri_bad_percent_encoding"],
    [`bitcoin:${BTC}#fragment`, "uri_fragment_not_allowed"],
    [`bitcoin:${BTC}?amount`, "uri_parameter_without_value"],
    [`bitcoin:${BTC}?amount=1&&label=x`, "uri_empty_parameter"],
  ]) {
    const v = check(uri);
    assert.equal(v.status, "invalid", uri);
    assert.ok(codes(v).includes(code), `${uri} -> ${codes(v)}`);
  }
  const unknown = check(`bitcoin:${BTC}?frobnicate=1`);
  assert.equal(unknown.status, "valid_with_warnings");
  assert.ok(codes(unknown).includes("uri_unknown_parameter"));
});

test("BIP-21 wrong-family address inside URI is invalid", () => {
  assert.equal(check(`bitcoin:${EVM}`).status, "invalid");
  assert.equal(check("bitcoin:").status, "invalid");
  const lnOnly = check("bitcoin:?lightning=lnbc1pvjluezpp5qqqsyqcyq5rqwzqfpg9scrgwpugp34xsejvtdghgqn0h9ynqp4sp5kgerxehn9qrsgq");
  assert.equal(lnOnly.status, "ambiguous");
  assert.ok(codes(lnOnly).includes("lightning_not_decoded"));
});

test("EIP-681 value in wei, scientific notation parsed exactly", () => {
  const v = check(`ethereum:${EVM}@1?value=1.5e18`);
  assert.equal(v.status, "valid");
  assert.equal(v.amount.decimal, "1.5");
  assert.equal(v.amount.minorUnits, "1500000000000000000");
  assert.equal(check(`ethereum:${EVM}?value=0.5`).status, "invalid"); // half a wei
  assert.ok(codes(check(`ethereum:${EVM}?value=0.5`)).includes("amount_not_whole_wei"));
  assert.equal(check(`ethereum:${EVM}@0`).status, "invalid");
  assert.equal(check(`ethereum:${EVM}@abc`).status, "invalid");
  assert.equal(check(`ethereum:pay-${EVM}`).status, "valid");
});

test("EIP-681 ERC-20 transfer checks the recipient parameter", () => {
  const contract = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"; // USDC
  const ok = check(`ethereum:${contract}/transfer?address=${EVM}&uint256=1000000`);
  assert.equal(ok.uri.recipient, EVM);
  assert.ok(codes(ok).includes("token_decimals_unknown"));
  const bad = check(`ethereum:${contract}/transfer?address=0x123&uint256=1`);
  assert.equal(bad.status, "invalid");
  const otherFn = check(`ethereum:${contract}/approve?address=${EVM}`);
  assert.ok(codes(otherFn).includes("eip681_function_not_verified"));
});

test("EIP-681 ENS name is ambiguous offline, never resolved by guessing", () => {
  const v = check("ethereum:vitalik.eth");
  assert.equal(v.status, "ambiguous");
  assert.ok(codes(v).includes("ens_name_not_resolvable_offline"));
});

test("Solana Pay amount, spl-token, references (repeatable), tx request", () => {
  const v = check(`solana:${SOL}?amount=1.25&label=shop`);
  assert.equal(v.amount.minorUnits, "1250000000");
  assert.equal(check(`solana:${SOL}?amount=0.0000000001`).status, "invalid");
  const refs = check(`solana:${SOL}?reference=${SOL}&reference=${SOL}`);
  assert.notEqual(refs.status, "invalid");
  assert.equal(check(`solana:${SOL}?spl-token=notanaddress`).status, "invalid");
  const txReq = check("solana:https://example.com/pay");
  assert.equal(txReq.status, "ambiguous");
  assert.ok(codes(txReq).includes("solana_transaction_request"));
});

test("Unsupported scheme is ambiguous, with the scheme named", () => {
  const v = check("litecoin:ltc1qw508d6qejxtdg4y5r3zarvary0c5xw7kgmn4n9");
  assert.equal(v.status, "ambiguous");
  assert.ok(codes(v).includes("unsupported_uri_scheme"));
});

test("Hostile characters are named, never stripped", () => {
  const cases = [
    [`bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4\u200b`, "zero_width_characters"],
    [`\u202e${BTC}`, "bidi_control_characters"],
    [`${BTC}\u2066`, "bidi_control_characters"],
    // Cyrillic а (U+0430) imitating Latin a, inside an EVM address
    ["0xde0B295669\u04309FD93d5F28D9Ec85E40f4cb697BAe", "homoglyph_characters"],
    // Fullwidth 0x
    ["\uff10\uff58de0B295669a9FD93d5F28D9Ec85E40f4cb697BAe", "homoglyph_characters"],
    [`${BTC.slice(0, 10)} ${BTC.slice(10)}`, "internal_whitespace"],
    [`${BTC}\u0000`, "control_characters"],
    [`${BTC}\u00a0x`, "internal_whitespace"],
    [`"${BTC}"`, "wrapped_in_quotes"],
  ];
  for (const [input, code] of cases) {
    const v = check(input);
    assert.equal(v.status, "invalid", JSON.stringify(input));
    assert.ok(codes(v).includes(code), `${code} in ${codes(v)}`);
    assert.equal(v.normalized, null);
  }
});

test("Surrounding whitespace warns but still checks the trimmed form", () => {
  const v = check(`  ${BTC}\n`);
  assert.equal(v.status, "valid_with_warnings");
  assert.ok(codes(v).includes("surrounding_whitespace"));
  assert.equal(v.normalized, BTC);
  assert.equal(v.input.trimmed, true);
});

test("Empty, whitespace-only, oversized and non-string inputs", () => {
  assert.ok(codes(check("")).includes("input_empty"));
  assert.ok(codes(check("   ")).includes("input_empty"));
  assert.ok(codes(check("a".repeat(4097))).includes("input_oversized"));
  for (const bad of [null, undefined, 42, {}, [], true]) {
    const v = check(bad);
    assert.equal(v.status, "invalid");
    assert.ok(codes(v).includes("input_not_a_string"));
  }
});

test("parseDecimalAmount exactness and rejections", () => {
  const ok = parseDecimalAmount("0.1", { decimals: 8, unit: "BTC" });
  assert.equal(ok.minorUnits, "10000000");
  assert.equal(parseDecimalAmount("0001.5000", { decimals: 8, unit: "BTC" }).decimal, "1.5");
  assert.equal(parseDecimalAmount("0", { decimals: 8, unit: "BTC" }).ok, true);
  assert.equal(parseDecimalAmount("+1", { decimals: 8, unit: "BTC" }).ok, false);
  assert.equal(parseDecimalAmount("1_000", { decimals: 8, unit: "BTC" }).ok, false);
  assert.equal(parseDecimalAmount("", { decimals: 8, unit: "BTC" }).ok, false);
});

test("parseWeiAmount exactness", () => {
  assert.equal(parseWeiAmount("1e18").decimal, "1");
  assert.equal(parseWeiAmount("123456789").minorUnits, "123456789");
  assert.equal(parseWeiAmount("1.000000000000000001e18").minorUnits,
    "1000000000000000001");
  assert.equal(parseWeiAmount("-1").ok, false);
  assert.equal(parseWeiAmount("1e999").ok, false);
});

test("Clipboard comparison: identical, poisoning pattern, case, different", () => {
  assert.equal(compareDestinations(BTC, BTC).status, "identical");

  const intended = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
  const poisoned = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa".replace("QGefi2", "XXXXXX");
  const cmp = compareDestinations(intended, poisoned);
  assert.equal(cmp.status, "poisoning_suspected");
  assert.ok(cmp.prefixMatch >= 4 && cmp.suffixMatch >= 4);
  assert.ok(cmp.findings.some((f) => f.code === "clipboard_poisoning_pattern"));

  assert.equal(
    compareDestinations(EVM, EVM.toLowerCase().replace("0x", "0x")).status,
    "case_difference_only");
  assert.equal(compareDestinations(BTC, EVM).status, "different");
  assert.equal(compareDestinations(BTC, null).status, "invalid_input");
  // Identical but invalid is still a do-not-send.
  const bothBad = compareDestinations("not an address", "not an address");
  assert.equal(bothBad.status, "identical");
  assert.ok(bothBad.findings.some((f) => f.code === "identical_but_invalid"));
});
