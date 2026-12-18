#!/usr/bin/env node
// PayeeCheck CLI. Exit codes: 0 = valid (warnings allowed, read them),
// 2 = ambiguous or invalid (do not send), 1 = usage error.
import { readFileSync } from "node:fs";
import { check, compareDestinations, VERSION } from "../src/payeecheck.js";

const USAGE = `payeecheck ${VERSION} — never guess where money is going

Usage:
  payeecheck <destination> [more destinations...]
  payeecheck --compare <intended> <pasted>
  echo <destination> | payeecheck --stdin

Options:
  --json              print the full JSON verdict
  --expect <family>   require a family: bitcoin | evm | solana | tron | stellar
  --network <name>    require a network: mainnet | testnet
  --compare <addr>    compare the destination against this intended address
                      (clipboard-poisoning check)
  --stdin             read destinations from stdin, one per line
  --help              this text
  --version           print version

Exit codes: 0 valid / valid with warnings, 2 ambiguous or invalid, 1 usage.`;

function parseArgs(argv) {
  const opts = { json: false, expect: null, network: null, compare: null, stdin: false, targets: [] };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--json") opts.json = true;
    else if (arg === "--stdin" || arg === "-") opts.stdin = true;
    else if (arg === "--help" || arg === "-h") opts.help = true;
    else if (arg === "--version" || arg === "-v") opts.version = true;
    else if (arg === "--expect") opts.expect = argv[++i];
    else if (arg === "--network") opts.network = argv[++i];
    else if (arg === "--compare") opts.compare = argv[++i];
    else if (arg.startsWith("--expect=")) opts.expect = arg.slice(9);
    else if (arg.startsWith("--network=")) opts.network = arg.slice(10);
    else if (arg.startsWith("--compare=")) opts.compare = arg.slice(10);
    else if (arg.startsWith("--")) opts.unknown = arg;
    else opts.targets.push(arg);
  }
  return opts;
}

const STATUS_LABEL = {
  valid: "VALID",
  valid_with_warnings: "VALID WITH WARNINGS — read them",
  ambiguous: "AMBIGUOUS — a human must decide, do not guess",
  invalid: "INVALID — do not send",
};

function printVerdict(verdict) {
  console.log(STATUS_LABEL[verdict.status] ?? verdict.status);
  const facts = [];
  if (verdict.family) facts.push(`family: ${verdict.family}`);
  if (verdict.addressType) facts.push(`type: ${verdict.addressType}`);
  if (verdict.network) facts.push(`network: ${verdict.network}`);
  facts.push(`checksum: ${verdict.checksum}`);
  console.log("  " + facts.join("  ·  "));
  if (verdict.normalized) console.log(`  normalised: ${verdict.normalized}`);
  if (verdict.amount) {
    console.log(
      `  amount: ${verdict.amount.decimal} ${verdict.amount.unit} ` +
      `(${verdict.amount.minorUnits} ${verdict.amount.minorUnit})`,
    );
  }
  if (verdict.candidates.length) {
    console.log(
      "  candidates: " +
      verdict.candidates.map((c) => c.family).join(", "),
    );
  }
  for (const f of verdict.findings) {
    const mark = f.severity === "error" ? "✗" : f.severity === "warning" ? "!" : "i";
    console.log(`  ${mark} [${f.code}] ${f.message}`);
  }
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) {
    console.log(USAGE);
    return 0;
  }
  if (opts.version) {
    console.log(VERSION);
    return 0;
  }
  if (opts.unknown) {
    console.error(`Unknown option: ${opts.unknown}\n\n${USAGE}`);
    return 1;
  }
  const families = ["bitcoin", "evm", "solana", "tron", "stellar"];
  if (opts.expect && !families.includes(opts.expect)) {
    console.error(`--expect must be one of: ${families.join(", ")}`);
    return 1;
  }
  if (opts.network && !["mainnet", "testnet"].includes(opts.network)) {
    console.error("--network must be mainnet or testnet");
    return 1;
  }

  let targets = opts.targets;
  if (opts.stdin) {
    targets = readFileSync(0, "utf8").split(/\r?\n/).filter((l) => l.trim() !== "");
  }
  if (targets.length === 0) {
    console.error(USAGE);
    return 1;
  }
  if (opts.compare && targets.length !== 1) {
    console.error("--compare takes exactly one pasted destination.");
    return 1;
  }

  let worst = 0;
  for (const target of targets) {
    const verdict = check(target, {
      expectFamily: opts.expect,
      expectNetwork: opts.network,
    });
    let comparison = null;
    if (opts.compare) {
      comparison = compareDestinations(opts.compare, target);
    }
    if (opts.json) {
      console.log(JSON.stringify(
        comparison ? { verdict, comparison } : verdict, null, 2,
      ));
    } else {
      printVerdict(verdict);
      if (comparison) {
        console.log(`  comparison: ${comparison.status}` +
          ` (shared prefix ${comparison.prefixMatch}, shared suffix ${comparison.suffixMatch})`);
        for (const f of comparison.findings) {
          const mark = f.severity === "error" ? "✗" : f.severity === "warning" ? "!" : "i";
          console.log(`  ${mark} [${f.code}] ${f.message}`);
        }
      }
      if (targets.length > 1) console.log("");
    }
    if (verdict.status === "invalid" || verdict.status === "ambiguous") worst = 2;
    if (comparison && comparison.status !== "identical") worst = 2;
  }
  return worst;
}

process.exit(main());
