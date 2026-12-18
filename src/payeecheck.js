// PayeeCheck core: validate a crypto payment destination, offline, with no
// keys and no network. The design rule is in the name of the project:
// never guess where money is going. Anything ambiguous is reported as
// ambiguous, anything hostile is named, and nothing is silently normalised.
//
// check(input, options?) -> verdict (plain JSON-serialisable object)
// compareDestinations(intended, pasted) -> clipboard-poisoning verdict
//
// Verdict status is one of:
//   "valid"               checksum/format verified, no findings that matter
//   "valid_with_warnings" usable, but read the findings (e.g. no checksum)
//   "ambiguous"           could be more than one thing; a human must decide
//   "invalid"             do not send to this
//
// This module never throws on hostile input, whatever type it is handed.

import {
  base32Decode,
  base58CheckDecode,
  base58CheckEncode,
  base58Decode,
  bech32Decode,
  bytesToHex,
  convertBits,
  crc16Xmodem,
  keccak256,
  utf8,
} from "./crypto.js";

export const VERSION = "1.0.0";

// Inputs longer than this are rejected unread: no legitimate address or
// payment URI comes close, and unbounded input is a denial-of-service
// vector against anything that embeds this check.
const MAX_INPUT_LENGTH = 4096;

// ------------------------------------------------------------ findings

function finding(code, severity, message) {
  return { code, severity, message };
}
const err = (code, message) => finding(code, "error", message);
const warn = (code, message) => finding(code, "warning", message);
const info = (code, message) => finding(code, "info", message);

function baseVerdict(input) {
  return {
    status: "invalid",
    kind: "unknown",
    family: null,
    network: null,
    addressType: null,
    checksum: "not_applicable",
    normalized: null,
    candidates: [],
    amount: null,
    uri: null,
    findings: [],
    input: {
      length: typeof input === "string" ? input.length : null,
      trimmed: false,
    },
  };
}

function finish(verdict, { ambiguous = false } = {}) {
  const hasError = verdict.findings.some((f) => f.severity === "error");
  const hasWarning = verdict.findings.some((f) => f.severity === "warning");
  if (hasError) verdict.status = "invalid";
  else if (ambiguous) verdict.status = "ambiguous";
  else if (hasWarning) verdict.status = "valid_with_warnings";
  else verdict.status = "valid";
  if (verdict.status === "invalid") verdict.normalized = null;
  return verdict;
}

// ------------------------------------------------- hostile character scan
// The characters below have no legitimate place in an address or payment
// URI. Each category is named in the verdict instead of being stripped,
// because "we quietly cleaned it up" is exactly how a poisoned clipboard
// wins: the user must see that what they pasted was tampered with.

const ZERO_WIDTH = new Map([
  [0x200b, "ZERO WIDTH SPACE"],
  [0x200c, "ZERO WIDTH NON-JOINER"],
  [0x200d, "ZERO WIDTH JOINER"],
  [0x2060, "WORD JOINER"],
  [0xfeff, "ZERO WIDTH NO-BREAK SPACE / BOM"],
  [0x00ad, "SOFT HYPHEN"],
  [0x180e, "MONGOLIAN VOWEL SEPARATOR"],
]);
const BIDI_CONTROLS = new Map([
  [0x202a, "LEFT-TO-RIGHT EMBEDDING"],
  [0x202b, "RIGHT-TO-LEFT EMBEDDING"],
  [0x202c, "POP DIRECTIONAL FORMATTING"],
  [0x202d, "LEFT-TO-RIGHT OVERRIDE"],
  [0x202e, "RIGHT-TO-LEFT OVERRIDE"],
  [0x2066, "LEFT-TO-RIGHT ISOLATE"],
  [0x2067, "RIGHT-TO-LEFT ISOLATE"],
  [0x2068, "FIRST STRONG ISOLATE"],
  [0x2069, "POP DIRECTIONAL ISOLATE"],
  [0x200e, "LEFT-TO-RIGHT MARK"],
  [0x200f, "RIGHT-TO-LEFT MARK"],
  [0x061c, "ARABIC LETTER MARK"],
]);
// Lookalikes for ASCII letters/digits used in address alphabets. The value
// is the ASCII character the glyph imitates.
const HOMOGLYPHS = new Map([
  ["а", "a"], ["е", "e"], ["о", "o"], ["р", "p"], ["с", "c"], ["у", "y"],
  ["х", "x"], ["і", "i"], ["ј", "j"], ["ѕ", "s"], ["һ", "h"], ["ԁ", "d"],
  ["А", "A"], ["В", "B"], ["Е", "E"], ["К", "K"], ["М", "M"], ["Н", "H"],
  ["О", "O"], ["Р", "P"], ["С", "C"], ["Т", "T"], ["Х", "X"], ["І", "I"],
  ["Ј", "J"], ["Ѕ", "S"],
  ["α", "a"], ["ο", "o"], ["ρ", "p"], ["τ", "t"], ["υ", "u"], ["χ", "x"],
  ["Α", "A"], ["Β", "B"], ["Ε", "E"], ["Η", "H"], ["Ι", "I"], ["Κ", "K"],
  ["Μ", "M"], ["Ν", "N"], ["Ο", "O"], ["Ρ", "P"], ["Τ", "T"], ["Χ", "X"],
  ["Ζ", "Z"],
  ["ℓ", "l"], ["Ｏ", "O"], ["ο", "o"],
]);

function describeCodePoint(ch) {
  return "U+" + ch.codePointAt(0).toString(16).toUpperCase().padStart(4, "0");
}

/**
 * Scan the trimmed input for hostile characters. Returns findings; any
 * error-severity finding means the input must not be validated further,
 * because what is on screen is not what would be sent.
 */
function scanHostileCharacters(text) {
  const findings = [];
  const zeroWidth = [];
  const bidi = [];
  const controls = [];
  const homoglyphs = [];
  const nonAscii = [];
  const internalWhitespace = [];

  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (ZERO_WIDTH.has(cp)) {
      zeroWidth.push(`${describeCodePoint(ch)} ${ZERO_WIDTH.get(cp)}`);
    } else if (BIDI_CONTROLS.has(cp)) {
      bidi.push(`${describeCodePoint(ch)} ${BIDI_CONTROLS.get(cp)}`);
    } else if (HOMOGLYPHS.has(ch)) {
      homoglyphs.push(
        `${describeCodePoint(ch)} "${ch}" imitates ASCII "${HOMOGLYPHS.get(ch)}"`,
      );
    } else if (cp >= 0xff01 && cp <= 0xff5e) {
      // Fullwidth forms of printable ASCII.
      const ascii = String.fromCharCode(cp - 0xfee0);
      homoglyphs.push(
        `${describeCodePoint(ch)} "${ch}" is the fullwidth form of "${ascii}"`,
      );
    } else if (cp === 0x3000 || (cp >= 0x2000 && cp <= 0x200a) || cp === 0x00a0) {
      internalWhitespace.push(describeCodePoint(ch));
    } else if (cp < 0x20 || (cp >= 0x7f && cp <= 0x9f)) {
      controls.push(describeCodePoint(ch));
    } else if (cp === 0x20 || cp === 0x09) {
      internalWhitespace.push(describeCodePoint(ch));
    } else if (cp > 0x7e) {
      nonAscii.push(`${describeCodePoint(ch)} "${ch}"`);
    }
  }

  const sample = (list) =>
    list.slice(0, 4).join(", ") + (list.length > 4 ? `, and ${list.length - 4} more` : "");

  if (zeroWidth.length) {
    findings.push(err("zero_width_characters",
      `Input contains invisible zero-width characters (${sample(zeroWidth)}). ` +
      "What you see is not what would be sent; do not use this destination."));
  }
  if (bidi.length) {
    findings.push(err("bidi_control_characters",
      `Input contains bidirectional text controls (${sample(bidi)}), which can ` +
      "make an address display in a different order than it is stored. Do not use it."));
  }
  if (homoglyphs.length) {
    findings.push(err("homoglyph_characters",
      `Input contains lookalike characters (${sample(homoglyphs)}). ` +
      "This is a classic address-spoofing trick; do not use this destination."));
  }
  if (controls.length) {
    findings.push(err("control_characters",
      `Input contains control characters (${sample(controls)}).`));
  }
  if (internalWhitespace.length) {
    findings.push(err("internal_whitespace",
      "Input contains whitespace inside the destination, not just around it."));
  }
  if (nonAscii.length) {
    findings.push(err("non_ascii_characters",
      `Input contains non-ASCII characters (${sample(nonAscii)}), which no ` +
      "supported address alphabet uses."));
  }
  return findings;
}

// -------------------------------------------------------- exact amounts
// Money amounts are parsed as decimal strings into BigInt minor units.
// Floating point never touches an amount: 0.1 + 0.2 class errors and
// exponent rounding are how payment requests quietly change value.

/**
 * Parse a plain decimal amount exactly.
 * Returns { ok, decimal, minorUnits (string), findings }.
 * Rejects signs, exponents, grouping separators, bare "." forms and any
 * precision beyond `decimals` places (rounding money is never our call).
 */
export function parseDecimalAmount(raw, { decimals, unit, maxWhole = null }) {
  const findings = [];
  const fail = (code, message) => ({ ok: false, findings: [err(code, message)] });

  if (typeof raw !== "string" || raw.length === 0) {
    return fail("amount_empty", "Amount is empty.");
  }
  if (/[eE]/.test(raw)) {
    return fail("amount_exponent_not_allowed",
      `Amount "${raw}" uses exponent notation; write the full decimal so the ` +
      "value can be checked digit by digit.");
  }
  if (/^[+-]/.test(raw)) {
    return fail("amount_signed", `Amount "${raw}" has a sign; payment amounts are unsigned.`);
  }
  if (/[,_ ]/.test(raw)) {
    return fail("amount_grouping_separator",
      `Amount "${raw}" contains a grouping separator or space; remove it so the digits are unambiguous.`);
  }
  const match = /^([0-9]+)(?:\.([0-9]+))?$/.exec(raw);
  if (!match) {
    return fail("amount_malformed",
      `Amount "${raw}" is not a plain decimal (digits, optionally one "." and more digits).`);
  }
  const whole = match[1];
  const fraction = match[2] ?? "";
  if (whole.length > 1 && whole.startsWith("0")) {
    findings.push(warn("amount_leading_zeros",
      `Amount "${raw}" has leading zeros; the value is clear but the form is non-canonical.`));
  }
  if (fraction.length > decimals) {
    return fail("amount_too_precise",
      `Amount "${raw}" has ${fraction.length} decimal places but ${unit} ` +
      `supports ${decimals}; accepting it would require rounding money.`);
  }
  const minor = BigInt(whole + fraction.padEnd(decimals, "0"));
  const decimal =
    fraction.replace(/0+$/, "") === ""
      ? whole.replace(/^0+(?=\d)/, "")
      : `${whole.replace(/^0+(?=\d)/, "")}.${fraction.replace(/0+$/, "")}`;
  if (minor === 0n) {
    findings.push(warn("amount_zero", "Amount is zero; a zero payment moves nothing."));
  }
  if (maxWhole !== null && BigInt(whole) > BigInt(maxWhole)) {
    return fail("amount_exceeds_maximum",
      `Amount "${raw}" ${unit} exceeds the maximum that can exist (${maxWhole} ${unit}).`);
  }
  return { ok: true, decimal, minorUnits: minor.toString(), findings };
}

/**
 * EIP-681 expresses value in wei and permits scientific notation
 * (value=1.5e18). Parse it exactly into a wei integer; a result that is
 * not a whole number of wei is rejected, never rounded.
 */
export function parseWeiAmount(raw) {
  const fail = (code, message) => ({ ok: false, findings: [err(code, message)] });
  if (typeof raw !== "string" || raw.length === 0) {
    return fail("amount_empty", "Value is empty.");
  }
  const match = /^([0-9]+)(?:\.([0-9]+))?(?:[eE]([+-]?[0-9]+))?$/.exec(raw);
  if (!match) {
    return fail("amount_malformed",
      `Value "${raw}" is not a valid EIP-681 wei amount.`);
  }
  const digits = (match[1] + (match[2] ?? "")).replace(/^0+(?=\d)/, "");
  const exponent = Number(match[3] ?? 0) - (match[2] ?? "").length;
  if (Math.abs(exponent) > 100) {
    return fail("amount_exponent_out_of_range",
      `Value "${raw}" has an unreasonable exponent.`);
  }
  let wei;
  if (exponent >= 0) {
    wei = BigInt(digits) * 10n ** BigInt(exponent);
  } else {
    const divisor = 10n ** BigInt(-exponent);
    if (BigInt(digits) % divisor !== 0n) {
      return fail("amount_not_whole_wei",
        `Value "${raw}" is not a whole number of wei; accepting it would require rounding.`);
    }
    wei = BigInt(digits) / divisor;
  }
  // Render the ETH decimal exactly from the wei integer.
  const weiStr = wei.toString().padStart(19, "0");
  const whole = weiStr.slice(0, -18).replace(/^0+(?=\d)/, "");
  const fraction = weiStr.slice(-18).replace(/0+$/, "");
  const decimal = fraction ? `${whole}.${fraction}` : whole;
  const findings = [];
  if (wei === 0n) findings.push(warn("amount_zero", "Value is zero wei."));
  return { ok: true, decimal, minorUnits: wei.toString(), findings };
}

// ---------------------------------------------------------- EVM (EIP-55)

export function toChecksumAddress(lowerHex40) {
  const hash = bytesToHex(keccak256(utf8(lowerHex40)));
  let out = "0x";
  for (let i = 0; i < 40; i++) {
    const ch = lowerHex40[i];
    out += /[a-f]/.test(ch) && parseInt(hash[i], 16) >= 8 ? ch.toUpperCase() : ch;
  }
  return out;
}

function checkEvm(text, verdict) {
  verdict.family = "evm";
  verdict.network = "mainnet"; // EVM addresses are chain-agnostic; see URI chainId
  verdict.addressType = "account";
  verdict.kind = "address";
  if (text.startsWith("0X")) {
    verdict.findings.push(warn("uppercase_0x_prefix",
      'Prefix is "0X"; the canonical prefix is lowercase "0x".'));
  }
  const hex = text.slice(2);
  if (!/^[0-9a-fA-F]*$/.test(hex)) {
    const bad = [...new Set([...hex].filter((c) => !/[0-9a-fA-F]/.test(c)))];
    verdict.findings.push(err("invalid_hex_characters",
      `EVM address contains non-hex characters: ${bad.map((c) => `"${c}"`).join(", ")}.`));
    return finish(verdict);
  }
  if (hex.length !== 40) {
    verdict.findings.push(err("evm_wrong_length",
      `EVM address must be 40 hex characters after "0x"; this has ${hex.length}.`));
    return finish(verdict);
  }
  const lower = hex.toLowerCase();
  const checksummed = toChecksumAddress(lower);
  verdict.normalized = checksummed;
  verdict.candidates.push({
    family: "evm", addressType: "account", network: "mainnet", checksum: "eip55",
  });
  if (/^0+$/.test(hex)) {
    verdict.findings.push(warn("zero_address",
      "This is the zero address. Funds sent here are unrecoverable."));
  }
  const hasLower = /[a-f]/.test(hex);
  const hasUpper = /[A-F]/.test(hex);
  if (hasLower && hasUpper) {
    if (text === checksummed) {
      verdict.checksum = "verified";
      verdict.findings.push(info("eip55_checksum_verified",
        "Mixed-case EIP-55 checksum verified."));
    } else {
      verdict.checksum = "failed";
      verdict.findings.push(err("eip55_checksum_failed",
        `EIP-55 checksum does not match. For these digits the checksummed ` +
        `form is ${checksummed}; a single changed letter case means a ` +
        "different or mistyped address — do not just re-case it and send."));
    }
  } else {
    verdict.checksum = "none";
    verdict.findings.push(warn("evm_unchecksummed",
      "Address is single-case, so it carries no EIP-55 checksum: a typo " +
      `would be undetectable. Checksummed form: ${checksummed}.`));
  }
  return finish(verdict);
}

// ------------------------------------------------------------- Bitcoin

const BTC_BASE58_VERSIONS = new Map([
  [0x00, { type: "p2pkh", network: "mainnet" }],
  [0x05, { type: "p2sh", network: "mainnet" }],
  [0x6f, { type: "p2pkh", network: "testnet" }],
  [0xc4, { type: "p2sh", network: "testnet" }],
]);
const SEGWIT_HRPS = new Map([
  ["bc", "mainnet"],
  ["tb", "testnet"],
  ["bcrt", "regtest"],
]);

function checkSegwit(text, decoded, verdict) {
  verdict.kind = "address";
  verdict.family = "bitcoin";
  verdict.network = SEGWIT_HRPS.get(decoded.hrp);
  verdict.checksum = "verified";
  if (decoded.wasUppercase) {
    verdict.findings.push(info("bech32_uppercase",
      "All-uppercase bech32 is valid (BIP-173); normalised to lowercase."));
  }
  if (decoded.data.length === 0) {
    verdict.findings.push(err("segwit_missing_witness_version",
      "Segwit address has no witness version."));
    return finish(verdict);
  }
  const version = decoded.data[0];
  if (version > 16) {
    verdict.findings.push(err("segwit_bad_witness_version",
      `Witness version ${version} is out of range (0-16).`));
    return finish(verdict);
  }
  const program = convertBits(decoded.data.slice(1), 5, 8, false);
  if (program === null) {
    verdict.findings.push(err("segwit_bad_program_padding",
      "Witness program has invalid padding bits."));
    return finish(verdict);
  }
  if (program.length < 2 || program.length > 40) {
    verdict.findings.push(err("segwit_bad_program_length",
      `Witness program is ${program.length} bytes; segwit allows 2-40.`));
    return finish(verdict);
  }
  // BIP-350: v0 uses bech32, v1+ uses bech32m. The wrong pairing is the
  // exact failure bech32m was created to prevent, so it is an error here.
  if (version === 0 && decoded.encoding !== "bech32") {
    verdict.findings.push(err("segwit_wrong_encoding",
      "Witness v0 addresses must use bech32, not bech32m (BIP-350)."));
    return finish(verdict);
  }
  if (version >= 1 && decoded.encoding !== "bech32m") {
    verdict.findings.push(err("segwit_wrong_encoding",
      `Witness v${version} addresses must use bech32m, not bech32 (BIP-350). ` +
      "This string's checksum is for the wrong encoding."));
    return finish(verdict);
  }
  if (version === 0) {
    if (program.length === 20) verdict.addressType = "p2wpkh";
    else if (program.length === 32) verdict.addressType = "p2wsh";
    else {
      verdict.findings.push(err("segwit_v0_bad_length",
        `Witness v0 program must be 20 (P2WPKH) or 32 (P2WSH) bytes; this is ${program.length}.`));
      return finish(verdict);
    }
  } else if (version === 1) {
    if (program.length === 32) {
      verdict.addressType = "p2tr";
    } else {
      // BIP-350 encoding-valid (its own test vectors include a 40-byte v1
      // program), but Taproot (BIP-341) is exactly 32 bytes. Anything else
      // is an undefined witness program: well-formed, not a known
      // destination type, and flagged as such rather than blessed.
      verdict.addressType = "witness-v1-nonstandard";
      verdict.findings.push(warn("segwit_v1_not_taproot",
        `Witness v1 program is ${program.length} bytes; Taproot is exactly ` +
        "32. The bech32m encoding is valid, but this is not a Taproot " +
        "destination and most wallets will refuse or mishandle it."));
    }
  } else {
    verdict.addressType = `witness-v${version}`;
    verdict.findings.push(warn("segwit_future_version",
      `Witness version ${version} is not yet defined by a deployed soft fork; ` +
      "most wallets cannot spend from it today."));
  }
  if (verdict.network !== "mainnet") {
    verdict.findings.push(warn("non_mainnet_address",
      `This is a Bitcoin ${verdict.network} address. Mainnet funds sent ` +
      "against it will not arrive where you expect."));
  }
  verdict.normalized = text.toLowerCase();
  verdict.candidates.push({
    family: "bitcoin", addressType: verdict.addressType,
    network: verdict.network, checksum: decoded.encoding,
  });
  return finish(verdict);
}

// ------------------------------------------------------------- Stellar

const STELLAR_VERSIONS = new Map([
  [48, { prefix: "G", type: "account", destination: true }],
  [96, { prefix: "M", type: "muxed-account", destination: true }],
  [16, { prefix: "C", type: "contract", destination: true }],
  [144, { prefix: "S", type: "secret-seed", destination: false, secret: true }],
  [152, { prefix: "T", type: "pre-auth-transaction", destination: false }],
  [184, { prefix: "X", type: "sha256-hash", destination: false }],
  [120, { prefix: "P", type: "signed-payload", destination: false }],
  [8, { prefix: "B", type: "claimable-balance", destination: false }],
  [88, { prefix: "L", type: "liquidity-pool", destination: false }],
]);

function checkStellar(text, verdict) {
  verdict.kind = "address";
  verdict.family = "stellar";
  verdict.network = "mainnet";
  const raw = base32Decode(text);
  if (raw === null) {
    verdict.findings.push(err("stellar_bad_encoding",
      "Stellar StrKey is not canonical base32 (bad length or non-zero padding bits)."));
    return finish(verdict);
  }
  const versionByte = raw[0];
  const known = STELLAR_VERSIONS.get(versionByte);
  const payload = raw.slice(0, -2);
  const storedCrc = raw[raw.length - 2] | (raw[raw.length - 1] << 8);
  const computedCrc = crc16Xmodem(payload);
  if (storedCrc !== computedCrc) {
    verdict.checksum = "failed";
    verdict.findings.push(err("stellar_checksum_failed",
      "Stellar StrKey CRC16 checksum does not match; the address was " +
      "mistyped or altered."));
    return finish(verdict);
  }
  verdict.checksum = "verified";
  if (!known) {
    verdict.findings.push(err("stellar_unknown_version",
      `StrKey version byte ${versionByte} is not a known Stellar type.`));
    return finish(verdict, { ambiguous: true });
  }
  verdict.addressType = known.type;
  if (known.secret) {
    // Never echo a secret back in a verdict that may be logged or shared.
    verdict.normalized = null;
    verdict.findings.push(err("secret_detected",
      "This is a Stellar SECRET seed (S...), not a destination. Whoever " +
      "holds it controls the account. Never share it, never paste it into " +
      "a website, and move funds if it has been exposed."));
    return finish(verdict);
  }
  if (!known.destination) {
    verdict.findings.push(err("stellar_not_a_destination",
      `This is a Stellar ${known.type} StrKey (${known.prefix}...), not an ` +
      "account you can pay. Sending to it is not possible / not meaningful."));
    return finish(verdict);
  }
  const expectedLength = known.type === "muxed-account" ? 43 : 35;
  if (raw.length !== expectedLength) {
    verdict.findings.push(err("stellar_bad_length",
      `Stellar ${known.type} StrKey must decode to ${expectedLength} bytes; this decodes to ${raw.length}.`));
    return finish(verdict);
  }
  verdict.normalized = text;
  verdict.candidates.push({
    family: "stellar", addressType: known.type,
    network: "mainnet", checksum: "crc16-xmodem",
  });
  return finish(verdict);
}

// ------------------------------------------- Base58 families (BTC/TRON/
// Solana/WIF). Order matters: a checksummed format that verifies wins
// outright; a checksummed format whose checksum fails is a typo, not an
// invitation to reinterpret the string as an unchecksummed Solana key.

function checkBase58(text, verdict) {
  verdict.kind = "address";
  const confused = [...new Set([...text].filter((c) => "0OIl".includes(c)))];
  const decoded = base58Decode(text);
  if (decoded === null) {
    verdict.findings.push(err("invalid_base58_characters",
      confused.length
        ? `Contains ${confused.map((c) => `"${c}"`).join(", ")}, which Base58 ` +
          "deliberately excludes to avoid visual confusion (0/O, I/l). " +
          "The address was mistyped or mis-copied."
        : "Contains characters outside the Base58 alphabet."));
    return finish(verdict);
  }

  const payload = base58CheckDecode(text);
  if (payload !== null) {
    verdict.checksum = "verified";
    // Bitcoin legacy / testnet
    if (payload.length === 21 && BTC_BASE58_VERSIONS.has(payload[0])) {
      const { type, network } = BTC_BASE58_VERSIONS.get(payload[0]);
      verdict.family = "bitcoin";
      verdict.network = network;
      verdict.addressType = type;
      verdict.normalized = text;
      verdict.candidates.push({
        family: "bitcoin", addressType: type, network, checksum: "base58check",
      });
      if (network !== "mainnet") {
        verdict.findings.push(warn("non_mainnet_address",
          "This is a Bitcoin testnet address. Mainnet funds sent against it " +
          "will not arrive where you expect."));
      }
      return finish(verdict);
    }
    // TRON
    if (payload.length === 21 && payload[0] === 0x41) {
      verdict.family = "tron";
      verdict.network = "mainnet";
      verdict.addressType = "account";
      verdict.normalized = text;
      verdict.candidates.push({
        family: "tron", addressType: "account",
        network: "mainnet", checksum: "base58check",
      });
      return finish(verdict);
    }
    // Bitcoin WIF private key — a secret, not a destination.
    if (
      (payload[0] === 0x80 || payload[0] === 0xef) &&
      (payload.length === 33 ||
        (payload.length === 34 && payload[33] === 0x01))
    ) {
      verdict.family = "bitcoin";
      verdict.addressType = "wif-private-key";
      verdict.normalized = null;
      verdict.findings.push(err("secret_detected",
        "This is a Bitcoin private key in WIF format, not a destination. " +
        "Whoever holds it controls the funds. Never share it, and move " +
        "funds if it has been exposed."));
      return finish(verdict);
    }
    // Checksum verifies but the version byte is not one we know: some
    // other chain's Base58Check address. Ambiguous, not invalid.
    verdict.findings.push(warn("unknown_base58check_version",
      `Base58Check checksum verifies, but version byte 0x${payload[0]
        .toString(16).padStart(2, "0")} with a ${payload.length}-byte payload ` +
      "is not Bitcoin, TRON or WIF. It belongs to some other network; " +
      "PayeeCheck will not guess which."));
    verdict.candidates.push({
      family: "unknown-base58check", addressType: null,
      network: "unknown", checksum: "base58check",
    });
    return finish(verdict, { ambiguous: true });
  }

  // Checksum failed. If the shape is exactly a checksummed family, say so:
  // this is a typo in a known format, the most dangerous near-miss.
  if (decoded.length === 25 && BTC_BASE58_VERSIONS.has(decoded[0])) {
    verdict.family = "bitcoin";
    verdict.checksum = "failed";
    verdict.findings.push(err("base58check_checksum_failed",
      "Shaped like a Bitcoin legacy address but the Base58Check checksum " +
      "fails: at least one character is wrong. Do not send."));
    return finish(verdict);
  }
  if (decoded.length === 25 && decoded[0] === 0x41) {
    verdict.family = "tron";
    verdict.checksum = "failed";
    verdict.findings.push(err("base58check_checksum_failed",
      "Shaped like a TRON address (0x41 prefix) but the Base58Check " +
      "checksum fails: at least one character is wrong. Do not send."));
    return finish(verdict);
  }

  // Solana: a bare 32-byte Base58 public key, no checksum exists.
  if (decoded.length === 32) {
    verdict.family = "solana";
    verdict.network = "mainnet";
    verdict.addressType = "account";
    verdict.checksum = "none";
    verdict.normalized = text;
    verdict.candidates.push({
      family: "solana", addressType: "account",
      network: "mainnet", checksum: "none",
    });
    verdict.findings.push(warn("solana_no_checksum",
      "Valid Solana shape (Base58, 32 bytes), but Solana addresses carry " +
      "no checksum: a mistyped character that still decodes to 32 bytes " +
      "cannot be detected by format alone. Compare the full string " +
      "against a trusted source, not just the first and last characters."));
    if (decoded.every((b) => b === 0)) {
      verdict.findings.push(info("solana_system_program",
        "This is the all-zero System Program address, not a wallet."));
    }
    return finish(verdict);
  }

  verdict.findings.push(err("unrecognized_base58_length",
    `Base58 string decodes to ${decoded.length} bytes, which matches no ` +
    "supported family (Bitcoin/TRON Base58Check is 25 bytes including " +
    "checksum; Solana is exactly 32)."));
  return finish(verdict);
}

// ------------------------------------------------------------ URI layer

function parseQuery(query, verdict, { repeatable = new Set() } = {}) {
  const params = new Map();
  if (query === null || query === "") return params;
  for (const pair of query.split("&")) {
    if (pair === "") {
      verdict.findings.push(err("uri_empty_parameter",
        "URI query contains an empty parameter (a doubled or trailing \"&\")."));
      continue;
    }
    const eq = pair.indexOf("=");
    if (eq === -1) {
      verdict.findings.push(err("uri_parameter_without_value",
        `URI parameter "${pair}" has no "=value" part.`));
      continue;
    }
    const rawKey = pair.slice(0, eq);
    const rawValue = pair.slice(eq + 1);
    let key, value;
    try {
      key = decodeURIComponent(rawKey);
      value = decodeURIComponent(rawValue);
    } catch {
      verdict.findings.push(err("uri_bad_percent_encoding",
        `URI parameter "${rawKey}" contains malformed percent-encoding.`));
      continue;
    }
    if (/[\u0000-\u001f\u007f]/.test(value)) {
      verdict.findings.push(err("uri_control_in_parameter",
        `URI parameter "${key}" decodes to a value containing control characters.`));
      continue;
    }
    if (params.has(key) && !repeatable.has(key)) {
      verdict.findings.push(err("uri_duplicate_parameter",
        `URI parameter "${key}" appears more than once. Different wallets ` +
        "keep different copies, so the payment is ambiguous."));
      continue;
    }
    if (repeatable.has(key)) {
      if (!params.has(key)) params.set(key, []);
      params.get(key).push(value);
    } else {
      params.set(key, value);
    }
  }
  return params;
}

function splitUri(text, verdict) {
  const colon = text.indexOf(":");
  const scheme = text.slice(0, colon);
  let rest = text.slice(colon + 1);
  if (scheme !== scheme.toLowerCase()) {
    verdict.findings.push(warn("uri_scheme_case",
      `URI scheme "${scheme}" is not lowercase; canonical payment URIs use lowercase.`));
  }
  if (rest.includes("#")) {
    verdict.findings.push(err("uri_fragment_not_allowed",
      "Payment URI contains a \"#\" fragment, which payment URI standards " +
      "do not define; wallets may drop or misread everything after it."));
    rest = rest.slice(0, rest.indexOf("#"));
  }
  const q = rest.indexOf("?");
  return {
    scheme: scheme.toLowerCase(),
    path: q === -1 ? rest : rest.slice(0, q),
    query: q === -1 ? null : rest.slice(q + 1),
  };
}

function attachAddressVerdict(verdict, addressText, expectedFamily) {
  if (addressText.includes("%")) {
    verdict.findings.push(err("uri_percent_encoded_address",
      "The address part of the URI is percent-encoded. Addresses are plain " +
      "ASCII; encoding them hides characters from visual inspection."));
    return null;
  }
  const inner = check(addressText, { expectFamily: expectedFamily });
  verdict.family = inner.family;
  verdict.network = inner.network;
  verdict.addressType = inner.addressType;
  verdict.checksum = inner.checksum;
  verdict.normalized = inner.normalized;
  verdict.candidates = inner.candidates;
  for (const f of inner.findings) {
    // The URI layer re-states the destination findings so the verdict is
    // self-contained; info findings from the inner check are kept too.
    verdict.findings.push(f);
  }
  return inner;
}

function checkBitcoinUri(text, verdict) {
  verdict.kind = "payment-uri";
  const { path, query } = splitUri(text, verdict);
  const params = parseQuery(query, verdict);
  verdict.uri = { scheme: "bitcoin", params: Object.fromEntries(params) };

  if (path === "" && params.has("lightning")) {
    verdict.family = "bitcoin";
    verdict.findings.push(warn("lightning_not_decoded",
      "This URI carries only a Lightning invoice, which PayeeCheck v1 does " +
      "not decode (stated non-goal). The destination inside it is unverified."));
    return finish(verdict, { ambiguous: true });
  }
  if (path === "") {
    verdict.findings.push(err("uri_missing_address",
      "bitcoin: URI has no address."));
    return finish(verdict);
  }
  attachAddressVerdict(verdict, path, "bitcoin");

  for (const [key, value] of params) {
    if (key === "amount") {
      const parsed = parseDecimalAmount(value, {
        decimals: 8, unit: "BTC", maxWhole: 21000000,
      });
      verdict.findings.push(...parsed.findings);
      if (parsed.ok) {
        verdict.amount = {
          raw: value, unit: "BTC", decimal: parsed.decimal,
          minorUnits: parsed.minorUnits, minorUnit: "satoshi", decimals: 8,
        };
      }
    } else if (key === "label" || key === "message") {
      // Display text only; length-capped so it cannot flood a wallet UI.
      if (value.length > 256) {
        verdict.findings.push(warn("uri_text_parameter_long",
          `URI "${key}" is ${value.length} characters; long display text can ` +
          "be used to push the real destination off screen."));
      }
    } else if (key === "lightning") {
      verdict.findings.push(warn("lightning_not_decoded",
        "URI also carries a Lightning invoice, which PayeeCheck v1 does not " +
        "decode; only the on-chain address above was verified."));
    } else if (key === "r") {
      verdict.findings.push(warn("uri_payment_protocol_url",
        "URI carries an r= payment-protocol URL. PayeeCheck is offline and " +
        "does not fetch it; the fetched request could name a different destination."));
    } else if (key.startsWith("req-")) {
      verdict.findings.push(err("uri_unknown_required_parameter",
        `URI requires parameter "${key}", which PayeeCheck does not ` +
        "understand. BIP-21 says such a payment must not be made blindly."));
    } else {
      verdict.findings.push(warn("uri_unknown_parameter",
        `Unknown bitcoin: URI parameter "${key}" ignored by this checker; ` +
        "a wallet might act on it."));
    }
  }
  return finish(verdict);
}

const KNOWN_CHAIN_IDS = new Map([
  [1, "Ethereum mainnet"], [10, "OP Mainnet"], [56, "BNB Smart Chain"],
  [137, "Polygon"], [8453, "Base"], [42161, "Arbitrum One"],
  [43114, "Avalanche C-Chain"], [11155111, "Sepolia testnet"],
]);

function checkEthereumUri(text, verdict) {
  verdict.kind = "payment-uri";
  const { path, query } = splitUri(text, verdict);
  const params = parseQuery(query, verdict);

  let rest = path;
  if (rest.startsWith("pay-")) {
    verdict.findings.push(info("eip681_pay_prefix",
      'EIP-681 "pay-" prefix present (payment request rather than a plain address).'));
    rest = rest.slice(4);
  }
  // path = address [@chainId] [/function]
  let functionName = null;
  const slash = rest.indexOf("/");
  if (slash !== -1) {
    functionName = rest.slice(slash + 1);
    rest = rest.slice(0, slash);
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(functionName)) {
      verdict.findings.push(err("eip681_bad_function_name",
        `EIP-681 function name "${functionName}" is not a plain identifier.`));
    }
  }
  let chainId = null;
  const at = rest.indexOf("@");
  let addressText = rest;
  if (at !== -1) {
    addressText = rest.slice(0, at);
    const chainText = rest.slice(at + 1);
    if (!/^[0-9]+$/.test(chainText) || BigInt(chainText) === 0n) {
      verdict.findings.push(err("eip681_bad_chain_id",
        `EIP-681 chain id "${chainText}" is not a positive integer.`));
    } else {
      chainId = Number(chainText);
      const known = KNOWN_CHAIN_IDS.get(chainId);
      verdict.findings.push(info("eip681_chain_id",
        `Payment is pinned to chain id ${chainId}${known ? ` (${known})` : ""}. ` +
        "Sending on a different chain is a different payment."));
      if (chainId === 11155111) verdict.network = "testnet";
    }
  }
  verdict.uri = {
    scheme: "ethereum",
    chainId,
    functionName,
    params: Object.fromEntries(params),
  };

  if (/^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/.test(addressText) && !addressText.startsWith("0x")) {
    verdict.family = "evm";
    verdict.findings.push(warn("ens_name_not_resolvable_offline",
      `"${addressText}" looks like an ENS / naming-service name. PayeeCheck ` +
      "is offline and cannot resolve it; a name can point anywhere, and can " +
      "be re-pointed. Resolve it through a trusted source and check the " +
      "resulting address."));
    return finish(verdict, { ambiguous: true });
  }
  if (addressText === "") {
    verdict.findings.push(err("uri_missing_address",
      "ethereum: URI has no address."));
    return finish(verdict);
  }
  attachAddressVerdict(verdict, addressText, "evm");
  if (chainId === 11155111) verdict.network = "testnet";

  for (const [key, value] of params) {
    if (key === "value") {
      const parsed = parseWeiAmount(value);
      verdict.findings.push(...parsed.findings);
      if (parsed.ok) {
        verdict.amount = {
          raw: value, unit: "ETH", decimal: parsed.decimal,
          minorUnits: parsed.minorUnits, minorUnit: "wei", decimals: 18,
        };
      }
    } else if (key === "gas" || key === "gasLimit" || key === "gasPrice") {
      if (!/^[0-9]+$/.test(value)) {
        verdict.findings.push(err("eip681_bad_gas_parameter",
          `EIP-681 "${key}" must be a non-negative integer; got "${value}".`));
      }
    } else if (functionName === "transfer" && key === "address") {
      // ERC-20 transfer: the URI target is the token contract, the real
      // recipient is this parameter. Check it as a destination in its own
      // right, and say plainly which is which.
      const recipient = check(value, { expectFamily: "evm" });
      verdict.uri.recipient = recipient.normalized;
      verdict.findings.push(info("eip681_token_transfer",
        "This is an ERC-20 transfer call: the URI address is the token " +
        `contract, and the recipient is the address parameter (${value}).`));
      for (const f of recipient.findings) {
        if (f.severity !== "info") {
          verdict.findings.push(finding(f.code, f.severity,
            `Recipient: ${f.message}`));
        }
      }
      if (recipient.status === "invalid") {
        verdict.findings.push(err("eip681_bad_recipient",
          "ERC-20 transfer recipient is not a valid EVM address."));
      }
    } else if (functionName === "transfer" && key === "uint256") {
      if (!/^[0-9]+$/.test(value)) {
        verdict.findings.push(err("eip681_bad_token_amount",
          `ERC-20 transfer amount "${value}" is not a non-negative integer of token base units.`));
      } else {
        verdict.amount = {
          raw: value, unit: "token base units", decimal: value,
          minorUnits: value, minorUnit: "token base unit", decimals: null,
        };
        verdict.findings.push(warn("token_decimals_unknown",
          "Token amount is in base units; without the token's decimals " +
          "(an on-chain fact PayeeCheck does not fetch) the human amount " +
          "cannot be stated."));
      }
    } else {
      verdict.findings.push(warn("uri_unknown_parameter",
        `Unknown ethereum: URI parameter "${key}" ignored by this checker; ` +
        "a wallet might act on it."));
    }
  }
  if (functionName !== null && functionName !== "transfer") {
    verdict.findings.push(warn("eip681_function_not_verified",
      `URI calls contract function "${functionName}". PayeeCheck verified ` +
      "the target address format only; what that function does with funds " +
      "is outside an offline format check."));
  }
  return finish(verdict);
}

function checkSolanaUri(text, verdict) {
  verdict.kind = "payment-uri";
  const { path, query } = splitUri(text, verdict);
  const params = parseQuery(query, verdict, {
    repeatable: new Set(["reference"]),
  });
  verdict.uri = {
    scheme: "solana",
    params: Object.fromEntries(
      [...params].map(([k, v]) => [k, v]),
    ),
  };

  if (/^https?:/i.test(path)) {
    verdict.family = "solana";
    verdict.findings.push(warn("solana_transaction_request",
      "This is a Solana Pay transaction request (an https URL the wallet " +
      "fetches). PayeeCheck is offline and cannot see what transaction " +
      "that URL would return; the destination is unverified."));
    return finish(verdict, { ambiguous: true });
  }
  if (path === "") {
    verdict.findings.push(err("uri_missing_address",
      "solana: URI has no recipient."));
    return finish(verdict);
  }
  attachAddressVerdict(verdict, path, "solana");

  for (const [key, value] of params) {
    if (key === "amount") {
      const parsed = parseDecimalAmount(value, { decimals: 9, unit: "SOL" });
      verdict.findings.push(...parsed.findings);
      if (parsed.ok) {
        verdict.amount = {
          raw: value, unit: "SOL", decimal: parsed.decimal,
          minorUnits: parsed.minorUnits, minorUnit: "lamport", decimals: 9,
        };
      }
    } else if (key === "spl-token") {
      const mint = check(value, { expectFamily: "solana" });
      if (mint.status === "invalid") {
        verdict.findings.push(err("solana_bad_spl_token",
          `spl-token mint "${value}" is not a valid Solana address.`));
      } else {
        verdict.findings.push(info("solana_spl_token",
          `Payment is in the SPL token with mint ${value}, not native SOL. ` +
          "Amount decimals depend on that mint."));
        if (verdict.amount) {
          verdict.findings.push(warn("token_decimals_unknown",
            "Amount was parsed at 9 decimals (SOL); the SPL token's own " +
            "decimals may differ, so the base-unit figure may not apply."));
        }
      }
    } else if (key === "reference") {
      for (const ref of value) {
        if (check(ref, { expectFamily: "solana" }).status === "invalid") {
          verdict.findings.push(err("solana_bad_reference",
            `reference "${ref}" is not a valid Solana address.`));
        }
      }
    } else if (key === "label" || key === "message" || key === "memo") {
      if (value.length > 256) {
        verdict.findings.push(warn("uri_text_parameter_long",
          `URI "${key}" is ${value.length} characters; long display text can ` +
          "be used to push the real destination off screen."));
      }
    } else {
      verdict.findings.push(warn("uri_unknown_parameter",
        `Unknown solana: URI parameter "${key}" ignored by this checker; ` +
        "a wallet might act on it."));
    }
  }
  return finish(verdict);
}

// ------------------------------------------------------------- main entry

const URI_SCHEMES = new Map([
  ["bitcoin", checkBitcoinUri],
  ["ethereum", checkEthereumUri],
  ["solana", checkSolanaUri],
]);

export function check(input, options = {}) {
  const verdict = baseVerdict(input);
  try {
    return checkInner(input, options ?? {}, verdict);
  } catch {
    // A validator that crashes on hostile input has failed its only job.
    verdict.findings.push(err("unparseable_input",
      "Input could not be parsed safely."));
    return finish(verdict);
  }
}

function checkInner(input, options, verdict) {
  if (typeof input !== "string") {
    verdict.findings.push(err("input_not_a_string",
      `Expected a string destination, got ${input === null ? "null" : typeof input}.`));
    return finish(verdict);
  }
  if (input.length > MAX_INPUT_LENGTH) {
    verdict.findings.push(err("input_oversized",
      `Input is ${input.length} characters; no legitimate address or ` +
      `payment URI exceeds ${MAX_INPUT_LENGTH}. Rejected unread.`));
    return finish(verdict);
  }
  const text = input.trim();
  verdict.input.trimmed = text !== input;
  if (text === "") {
    verdict.findings.push(err("input_empty",
      input.length === 0
        ? "Input is empty."
        : "Input is only whitespace."));
    return finish(verdict);
  }
  if (verdict.input.trimmed) {
    verdict.findings.push(warn("surrounding_whitespace",
      "Input had leading/trailing whitespace, which was trimmed for " +
      "checking. Confirm the trimmed form is the destination you meant."));
  }
  if (/^["'`].*["'`]$/.test(text) && text.length > 2) {
    verdict.findings.push(err("wrapped_in_quotes",
      "Input is wrapped in quotes, as when copied from JSON or code. " +
      "Remove the quotes yourself and check again; PayeeCheck does not " +
      "strip them silently."));
    return finish(verdict);
  }

  const hostile = scanHostileCharacters(text);
  if (hostile.length) {
    verdict.findings.push(...hostile);
    return finish(verdict);
  }

  let result;
  const schemeMatch = /^([A-Za-z][A-Za-z0-9+.-]*):/.exec(text);
  if (schemeMatch && !/^[0-9a-fA-F]{40}$/.test(text)) {
    const scheme = schemeMatch[1].toLowerCase();
    const handler = URI_SCHEMES.get(scheme);
    if (handler) {
      result = handler(text, verdict);
    } else {
      verdict.kind = "payment-uri";
      verdict.findings.push(warn("unsupported_uri_scheme",
        `URI scheme "${scheme}:" is not one PayeeCheck verifies ` +
        "(bitcoin:, ethereum:, solana:). The destination inside it is unchecked."));
      result = finish(verdict, { ambiguous: true });
    }
  } else if (/^0[xX]/.test(text)) {
    result = checkEvm(text, verdict);
  } else {
    result = checkBareAddress(text, verdict);
  }

  // Caller expectations: a perfectly valid address on the wrong network
  // is still the wrong destination.
  const expectFamily = options.expectFamily ?? null;
  const expectNetwork = options.expectNetwork ?? null;
  if (expectFamily && result.family && result.family !== expectFamily) {
    result.findings.push(err("family_mismatch",
      `Expected a ${expectFamily} destination but this is ${result.family}. ` +
      "Sending across families loses funds."));
    result = finish(result);
  }
  if (expectNetwork && result.network && result.network !== expectNetwork) {
    result.findings.push(err("network_mismatch",
      `Expected ${expectNetwork} but this destination is ${result.network}.`));
    result = finish(result);
  }
  return result;
}

function checkBareAddress(text, verdict) {
  // Bech32 family: known Bitcoin HRPs are decisive. An unknown HRP only
  // counts if the checksum actually verifies — otherwise the string may
  // be a Base58 address that happens to contain a "1".
  const bech32Shape = /^([A-Za-z]{1,83})1[qpzry9x8gf2tvdw0s3jn54khce6mua7lQPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{6,}$/.exec(text);
  if (bech32Shape) {
    const hrp = bech32Shape[1].toLowerCase();
    const decoded = bech32Decode(text);
    if (SEGWIT_HRPS.has(hrp)) {
      if (decoded.error) {
        verdict.kind = "address";
        verdict.family = "bitcoin";
        verdict.network = SEGWIT_HRPS.get(hrp);
        verdict.checksum = decoded.error === "checksum_mismatch" ? "failed" : "not_applicable";
        const messages = {
          checksum_mismatch:
            "Bech32 checksum fails: at least one character is wrong. Do not send.",
          mixed_case:
            "Bech32 must be all-lowercase or all-uppercase, never mixed (BIP-173).",
          too_long:
            "Bech32 string exceeds the 90-character BIP-173 limit.",
          invalid_character:
            "Contains characters outside the bech32 alphabet (note: 1, b, i, o are excluded).",
        };
        verdict.findings.push(err(`bech32_${decoded.error}`,
          messages[decoded.error] ?? `Invalid bech32 encoding (${decoded.error}).`));
        return finish(verdict);
      }
      return checkSegwit(text, decoded, verdict);
    }
    if (!decoded.error) {
      verdict.kind = "address";
      verdict.checksum = "verified";
      verdict.findings.push(warn("unknown_bech32_network",
        `Bech32 checksum verifies, but human-readable part "${decoded.hrp}" ` +
        "is not a Bitcoin network (bc/tb/bcrt). This is some other chain's " +
        "address; PayeeCheck will not guess which."));
      verdict.candidates.push({
        family: "unknown-bech32", addressType: null,
        network: "unknown", checksum: decoded.encoding,
      });
      return finish(verdict, { ambiguous: true });
    }
    // Fall through: maybe Base58 after all.
  }

  // Stellar StrKey: fixed lengths, base32 alphabet.
  if (/^[A-Z2-7]{56}$/.test(text) || /^[A-Z2-7]{69}$/.test(text)) {
    return checkStellar(text, verdict);
  }
  if (/^[a-z2-7]{56}$/.test(text)) {
    verdict.kind = "address";
    verdict.family = "stellar";
    verdict.findings.push(err("stellar_lowercase",
      "This looks like a Stellar StrKey typed in lowercase. StrKeys are " +
      "uppercase base32 and case is significant; do not just uppercase it " +
      "and send — get the address again from a trusted source."));
    return finish(verdict);
  }

  // TRON hex form: 0x41 prefix + 20 bytes, written as 42 hex characters.
  // It has no checksum, unlike the Base58Check form.
  if (/^41[0-9a-fA-F]{40}$/.test(text)) {
    verdict.kind = "address";
    verdict.family = "tron";
    verdict.network = "mainnet";
    verdict.addressType = "account";
    verdict.checksum = "none";
    const payload = new Uint8Array(
      text.match(/../g).map((pair) => parseInt(pair, 16)),
    );
    verdict.normalized = base58CheckEncode(payload);
    verdict.candidates.push({
      family: "tron", addressType: "account",
      network: "mainnet", checksum: "none",
    });
    verdict.findings.push(warn("tron_hex_no_checksum",
      "TRON address in hex form, which carries no checksum. The " +
      `checksummed Base58 form is ${verdict.normalized}; prefer that.`));
    return finish(verdict);
  }

  // Bare 40 hex: almost certainly an EVM address missing its prefix, but
  // "almost certainly" is not a destination. Ambiguous, with the candidate.
  if (/^[0-9a-fA-F]{40}$/.test(text)) {
    verdict.kind = "address";
    verdict.findings.push(warn("missing_0x_prefix",
      "40 hex characters with no \"0x\" prefix. This could be an EVM " +
      "address that lost its prefix, or a fragment of something else. " +
      "PayeeCheck will not add the prefix for you."));
    verdict.candidates.push({
      family: "evm", addressType: "account",
      network: "mainnet", checksum: "none",
    });
    return finish(verdict, { ambiguous: true });
  }

  // Bare 64 hex: a hash, or a raw private key. Either way, not a
  // destination, and possibly a secret — never echo it back normalised.
  if (/^[0-9a-fA-F]{64}$/.test(text)) {
    verdict.kind = "unknown";
    verdict.findings.push(err("possible_hash_or_private_key",
      "64 hex characters is a hash or a raw private key, not a payment " +
      "destination. If it is a private key, treat it as exposed."));
    return finish(verdict, { ambiguous: true });
  }

  // Lightning invoice prefixes, named so the user is not left guessing.
  if (/^ln(bc|tb|bcrt|tbs)[0-9]/i.test(text)) {
    verdict.kind = "payment-uri";
    verdict.family = "bitcoin";
    verdict.findings.push(warn("lightning_not_decoded",
      "This is a Lightning invoice (BOLT11), which PayeeCheck v1 does " +
      "not decode (stated non-goal). The destination and amount inside " +
      "it are unverified."));
    return finish(verdict, { ambiguous: true });
  }

  if (/^[1-9A-HJ-NP-Za-km-z]+$/.test(text) || /[0OIl]/.test(text)) {
    return checkBase58(text, verdict);
  }

  verdict.findings.push(err("unrecognized_format",
    "Input matches no supported destination format (Bitcoin, EVM, " +
    "Solana, TRON, Stellar, or their payment URIs)."));
  return finish(verdict);
}

// ------------------------------------------------- clipboard poisoning
// The classic swap attack: malware replaces a copied address with the
// attacker's, chosen to share the first and last few characters because
// that is all most people compare. compareDestinations makes the whole
// string the unit of comparison and names the pattern when it appears.

export function compareDestinations(intended, pasted) {
  const result = {
    status: "different",
    prefixMatch: 0,
    suffixMatch: 0,
    firstDifferenceIndex: null,
    intended: null,
    pasted: null,
    findings: [],
  };
  if (typeof intended !== "string" || typeof pasted !== "string") {
    result.status = "invalid_input";
    result.findings.push(err("compare_input_not_a_string",
      "Both destinations must be strings to compare."));
    return result;
  }
  const a = intended.trim();
  const b = pasted.trim();
  const verdictA = check(a);
  const verdictB = check(b);
  result.intended = { status: verdictA.status, family: verdictA.family };
  result.pasted = { status: verdictB.status, family: verdictB.family };

  if (a === b) {
    result.status = "identical";
    result.prefixMatch = a.length;
    result.suffixMatch = a.length;
    result.findings.push(info("destinations_identical",
      "Pasted destination is character-for-character identical to the intended one."));
    if (verdictB.status === "invalid") {
      result.findings.push(err("identical_but_invalid",
        "The destinations match, but the destination itself is invalid. Do not send."));
    }
    return result;
  }

  let prefix = 0;
  while (prefix < Math.min(a.length, b.length) && a[prefix] === b[prefix]) prefix++;
  let suffix = 0;
  while (
    suffix < Math.min(a.length, b.length) - prefix &&
    a[a.length - 1 - suffix] === b[b.length - 1 - suffix]
  ) suffix++;
  result.prefixMatch = prefix;
  result.suffixMatch = suffix;
  result.firstDifferenceIndex = prefix;

  if (a.toLowerCase() === b.toLowerCase()) {
    result.status = "case_difference_only";
    result.findings.push(warn("case_difference_only",
      "Destinations differ only in letter case. For EIP-55 and bech32, " +
      "case carries checksum information, so this is not automatically " +
      "the same destination — check the pasted form's own verdict."));
    return result;
  }

  const similarLength = Math.abs(a.length - b.length) <= 2;
  if (prefix >= 4 && suffix >= 4 && similarLength) {
    result.status = "poisoning_suspected";
    result.findings.push(err("clipboard_poisoning_pattern",
      `Pasted destination shares the first ${prefix} and last ${suffix} ` +
      "characters with the intended one but differs in the middle. This " +
      "is the signature of a clipboard address-swap attack. Do not send; " +
      "re-copy from the original source and compare again."));
    return result;
  }

  result.status = "different";
  result.findings.push(err("destinations_differ",
    `Pasted destination is not the intended one (first difference at ` +
    `character ${prefix + 1}). Do not send until you know why.`));
  return result;
}
