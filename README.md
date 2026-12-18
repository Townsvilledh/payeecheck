# PayeeCheck

**Never guess where money is going.**

PayeeCheck is an offline, no-keys validator for crypto payment
destinations. Paste an address or a payment URI; it returns a verdict with
reasons, and it refuses to guess when the input is ambiguous.

**Discipline: Precision** — Code Olympics Winter Championship 2026.
Solo entry. All project code was written inside the 72-hour window
(18–21 December 2026); the commit history shows the build.

Live page: https://townsvilledh.github.io/payeecheck/
(the same core module as the CLI, running entirely in the tab)

## Why

Most irreversible crypto losses are not hacks. They are a destination that
was *almost* right: one character mistyped, a testnet address used on
mainnet, a clipboard swapped by malware for an address sharing the first
and last few characters, an invisible Unicode character riding along in a
copy-paste, an amount quietly rounded by floating point, a private key
pasted where an address belonged. Format checkers that answer a bare
`true`/`false` — or worse, silently "clean up" the input — do not help at
the moment that matters.

PayeeCheck's answer is a verdict, not a boolean:

| Status | Meaning |
|---|---|
| `valid` | Format and checksum verified, nothing to flag |
| `valid_with_warnings` | Usable, but read the findings (e.g. no checksum exists) |
| `ambiguous` | Could be more than one thing; a human must decide |
| `invalid` | Do not send to this |

Every finding has a stable machine-readable `code`, a severity
(`error` / `warning` / `info`) and a human message that says what is wrong
and why it matters. Nothing is silently normalised: surrounding whitespace,
quote-wrapping, lowercase Stellar keys, missing `0x` prefixes and
percent-encoded addresses are all *named*, not fixed behind your back.

## Run it

Requires Node.js 18 or newer. There are no dependencies to install.

```bash
git clone https://github.com/Townsvilledh/payeecheck.git
cd payeecheck

# CLI
node bin/payeecheck.mjs bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4
node bin/payeecheck.mjs --json "bitcoin:1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa?amount=0.001"
node bin/payeecheck.mjs --expect evm 0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe
node bin/payeecheck.mjs --compare <intended-address> <pasted-address>
echo <destination> | node bin/payeecheck.mjs --stdin

# Web page (or just open index.html / the live link above)
npm run serve        # http://127.0.0.1:8137

# Tests — one command, as the Precision brief requires
npm test
```

CLI exit codes: `0` valid (warnings allowed — read them), `2` ambiguous or
invalid, `1` usage error. That makes it usable as a gate in scripts:
`payeecheck "$DEST" || exit 1`.

As a library:

```js
import { check, compareDestinations } from "./src/payeecheck.js";

const verdict = check("ethereum:0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe@1?value=1.5e18");
// verdict.status === "valid"
// verdict.amount === { decimal: "1.5", unit: "ETH", minorUnits: "1500000000000000000", ... }

const cmp = compareDestinations(intendedAddress, pastedAddress);
// cmp.status: "identical" | "case_difference_only" |
//             "poisoning_suspected" | "different" | "invalid_input"
```

## What it checks

**Address families — real checksums, not regex theatre**

- **Bitcoin** Base58Check P2PKH/P2SH (mainnet + testnet), and segwit
  bech32/bech32m (BIP-173/BIP-350): witness version/program rules, the
  v0-must-be-bech32 / v1+-must-be-bech32m pairing, P2WPKH/P2WSH/P2TR
  typing, `bc`/`tb`/`bcrt` networks.
- **EVM** EIP-55 mixed-case checksum. Single-case addresses are
  `valid_with_warnings` (no checksum to verify); a mixed-case address
  whose checksum fails is `invalid`, with the correct casing shown but
  *not* applied for you. Zero address flagged.
- **Solana** Base58 exactly-32-bytes. Solana has no checksum, so a
  well-formed address is `valid_with_warnings` with that stated plainly.
- **TRON** Base58Check with the `0x41` prefix, plus the hex form
  (flagged as unchecksummed, with the Base58Check form supplied).
- **Stellar** StrKey base32 + CRC16-XModem: account (`G`), muxed (`M`),
  contract (`C`) are destinations; secret seed (`S`), pre-auth (`T`),
  hash (`X`) and friends are recognised and rejected as non-destinations.

**Secrets pasted as destinations** — Stellar secret seeds and Bitcoin WIF
private keys are detected, rejected, and **never echoed back** in the
verdict (verdicts get logged and shared; secrets must not ride along).
A bare 64-hex string is called out as a hash or raw private key.

**Payment URIs, amounts exact**

- `bitcoin:` (BIP-21), `ethereum:` (EIP-681, including `pay-`, `@chainId`,
  ERC-20 `transfer` recipient checking), `solana:` (Solana Pay, including
  repeatable `reference` and `spl-token`).
- Amounts are parsed as decimal strings into BigInt minor units —
  satoshis, wei, lamports. Floating point never touches an amount.
  Exponent notation, signs, grouping separators, `.5` / `1.` forms and
  precision beyond the unit (a 9th decimal place on BTC) are rejected
  rather than rounded. EIP-681 wei values may use scientific notation
  (`value=1.5e18`) and are still parsed exactly; a non-whole-wei result
  is rejected.
- Duplicate parameters, unknown `req-` parameters (BIP-21: must not pay
  blindly), malformed percent-encoding, fragments, control characters in
  decoded parameters and percent-encoded addresses are all errors.
  Unknown optional parameters are warnings: a wallet might act on them.

**Hostile-input layer** — each named in the verdict, never stripped:

- zero-width characters (U+200B–U+200D, U+2060, U+FEFF, soft hyphen…)
- bidirectional controls (U+202A–U+202E, U+2066–U+2069, marks) that can
  make an address *display* in a different order than it is stored
- homoglyph lookalikes (Cyrillic/Greek imitations of ASCII, fullwidth
  forms), with the imitated character named
- internal whitespace (including NBSP and other Unicode spaces),
  control characters, non-ASCII generally
- oversized input (> 4096 chars rejected unread — a DoS guard for
  anything embedding this check), empty/whitespace-only, non-strings
- Base58 confusion glyphs (`0`, `O`, `I`, `l`) named as such
- wrong-network and wrong-family destinations, via `--expect` /
  `--network` and testnet/regtest detection

**Clipboard-poisoning comparison** — `compareDestinations(intended,
pasted)` compares the whole string, and specifically flags the swap-attack
signature: same first ≥4 and last ≥4 characters, different middle,
similar length → `poisoning_suspected`.

**Ambiguity is a first-class result** — a checksum-valid bech32 string
with an unknown human-readable part, a Base58Check string with an unknown
version byte, 40 hex characters with no `0x`, an ENS name (unresolvable
offline), a Lightning invoice, a Solana Pay transaction-request URL, an
unsupported URI scheme: all `ambiguous` with candidates and reasons,
never a confident wrong answer.

## Edge cases, named

Covered and tested, beyond the obvious: bech32 mixed case; bech32m/bech32
pairing both ways; a 40-byte witness-v1 program (BIP-350 encoding-valid,
not Taproot — warned, see Decisions); future witness versions; uppercase
bech32 normalisation; EIP-55 all-upper/all-lower spec vectors; single-case
flip breaking EIP-55; TRON hex↔Base58; Stellar muxed length, lowercase
StrKey, non-canonical base32 padding bits; WIF and Stellar-seed redaction;
amounts at exactly 21,000,000 BTC and one satoshi of precision too many;
half a wei; duplicate vs repeatable URI parameters; `req-` parameters;
ENS names; zero address; System Program address; quote-wrapped and
whitespace-padded pastes; seeded fuzz over hostile alphabets and
arbitrary Unicode (25,000 cases) asserting no throw, a well-formed
verdict, JSON round-trip, and `normalized: null` whenever invalid;
single-character mutations of checksummed addresses (1,200 cases) always
invalid; Base58 round-trip property.

**Not handled, said plainly:** Lightning invoice decoding (BOLT11) —
detected and reported `ambiguous`, not decoded. ENS/name resolution —
offline by design. Token decimals for ERC-20/SPL amounts — an on-chain
fact, flagged as unknown rather than fetched. Address *ownership*,
balance, existence or contract behaviour — a format check cannot know
these, and PayeeCheck does not pretend to. Chains beyond the five
families above are `ambiguous`/`invalid`, not guessed.

## Decisions

- **Zero dependencies, hand-rolled primitives.** SHA-256, Keccak-256
  (original Keccak padding, *not* SHA3-256 — confusing them breaks
  EIP-55), CRC16-XModem, Base58/Base32, bech32/bech32m are implemented
  from their specifications in `src/crypto.js` and pinned to published
  test vectors. The same module runs in Node and in the browser tab, so
  the web page needs no build step and makes no network calls.
- **Warnings are honest, not noise.** Solana and single-case EVM
  addresses carry no checksum; calling them plainly "valid" would
  overclaim. They are `valid_with_warnings` with the reason stated.
- **A checksum failure is never reinterpreted.** A string shaped like a
  TRON/Bitcoin address whose checksum fails is reported as a typo in
  that family — not quietly re-read as some unchecksummed format it
  might also fit.
- **BIP-350 over BIP-341 strictness for witness v1.** A v1 program that
  is not 32 bytes is bech32m-encoding-valid (BIP-350's own vectors
  include one) but is not Taproot. It is `valid_with_warnings`, typed
  `witness-v1-nonstandard`, never blessed as `p2tr`.
- **Strict amount grammar.** BIP-21's ABNF tolerates forms like `.5`;
  PayeeCheck does not. Money amounts should be unambiguous digit strings.
- **Secrets are redacted by construction.** The verdict never contains
  the input, and `normalized` is `null` for secrets and for anything
  invalid, so a logged verdict cannot leak a key.
- **Never throws.** `check()` accepts any JavaScript value and returns a
  verdict. A validator that crashes on hostile input has failed its
  only job.

## AI use

Built with an AI coding assistant (Muse) under the entrant's direction:
the entrant chose the lane, the project and the scope before kickoff and
approved the plan; the assistant wrote the code inside the window, and
the entrant can explain every part of it. Test vectors come from the
public specifications (BIP-173, BIP-350, EIP-55, EIP-681, BIP-21,
Solana Pay, Stellar StrKey, FIPS 180-4), not from the implementation.

## Layout

```
src/crypto.js       primitives from spec: SHA-256, Keccak-256, CRC16,
                    Base58(+Check), Base32, bech32/bech32m
src/payeecheck.js   verdict engine: families, URIs, hostile layer,
                    clipboard comparison, exact amounts
bin/payeecheck.mjs  CLI (exit codes 0/2/1)
bin/serve.mjs       tiny static server for the web page
index.html, web/    offline web page over the same core
test/               node:test suite — vectors, URI/hostile, fuzz, CLI
```

MIT licensed.
