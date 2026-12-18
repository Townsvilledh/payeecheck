import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const CLI = fileURLToPath(new URL("../bin/payeecheck.mjs", import.meta.url));
const BTC = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";

function run(args, input) {
  return spawnSync(process.execPath, [CLI, ...args], {
    input, encoding: "utf8",
  });
}

test("CLI: valid destination exits 0, invalid and ambiguous exit 2", () => {
  assert.equal(run([BTC]).status, 0);
  assert.match(run([BTC]).stdout, /VALID/);
  assert.equal(run(["1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb"]).status, 2);
  assert.equal(run(["de0b295669a9fd93d5f28d9ec85e40f4cb697bae"]).status, 2);
});

test("CLI: --json emits a parseable verdict", () => {
  const out = execFileSync(process.execPath, [CLI, "--json", BTC], { encoding: "utf8" });
  const verdict = JSON.parse(out);
  assert.equal(verdict.status, "valid");
  assert.equal(verdict.family, "bitcoin");
});

test("CLI: --expect and --compare", () => {
  assert.equal(run(["--expect", "evm", BTC]).status, 2);
  assert.equal(run(["--expect", "bitcoin", BTC]).status, 0);
  assert.equal(run(["--compare", BTC, BTC]).status, 0);
  const poisoned = BTC.replace("d6qejx", "XXXXXX");
  const cmp = run(["--compare", BTC, poisoned]);
  assert.equal(cmp.status, 2);
  assert.match(cmp.stdout, /poisoning_suspected/);
});

test("CLI: stdin, usage errors, version", () => {
  assert.equal(run(["--stdin"], BTC + "\n").status, 0);
  assert.equal(run([]).status, 1);
  assert.equal(run(["--nonsense"]).status, 1);
  assert.equal(run(["--expect", "dogecoin", BTC]).status, 1);
  assert.match(run(["--version"]).stdout, /^\d+\.\d+\.\d+/);
});
