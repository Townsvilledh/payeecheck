// Web front end: same core module as the CLI, running entirely in the tab.
import { check, compareDestinations } from "../src/payeecheck.js";

const $ = (id) => document.getElementById(id);
const destinationEl = $("destination");
const intendedEl = $("intended");
const expectEl = $("expect");
const resultEl = $("result");

const STATUS_TEXT = {
  valid: "VALID",
  valid_with_warnings: "VALID WITH WARNINGS — read them",
  ambiguous: "AMBIGUOUS — a human must decide, do not guess",
  invalid: "INVALID — do not send",
};

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function renderFindings(findings) {
  const list = el("ul", "findings");
  for (const f of findings) {
    const item = el("li", `finding ${f.severity}`);
    item.append(
      el("span", "mark", f.severity === "error" ? "✗" : f.severity === "warning" ? "!" : "i"),
      el("code", "code", f.code),
      el("span", null, f.message),
    );
    list.append(item);
  }
  return list;
}

function run() {
  const destination = destinationEl.value;
  const verdict = check(destination, {
    expectFamily: expectEl.value || null,
  });
  resultEl.replaceChildren();
  resultEl.hidden = false;
  resultEl.dataset.status = verdict.status;

  resultEl.append(el("h2", "status", STATUS_TEXT[verdict.status] ?? verdict.status));

  const facts = [];
  if (verdict.family) facts.push(`family: ${verdict.family}`);
  if (verdict.addressType) facts.push(`type: ${verdict.addressType}`);
  if (verdict.network) facts.push(`network: ${verdict.network}`);
  facts.push(`checksum: ${verdict.checksum}`);
  resultEl.append(el("p", "facts", facts.join("  ·  ")));

  if (verdict.normalized) {
    const p = el("p", "normalised");
    p.append(el("span", null, "normalised: "), el("code", null, verdict.normalized));
    resultEl.append(p);
  }
  if (verdict.amount) {
    resultEl.append(el("p", "amount",
      `amount: ${verdict.amount.decimal} ${verdict.amount.unit} ` +
      `(${verdict.amount.minorUnits} ${verdict.amount.minorUnit})`));
  }
  if (verdict.candidates.length) {
    resultEl.append(el("p", "candidates",
      "candidates: " + verdict.candidates.map((c) => c.family).join(", ")));
  }
  if (verdict.findings.length) resultEl.append(renderFindings(verdict.findings));

  const intended = intendedEl.value.trim();
  if (intended) {
    const comparison = compareDestinations(intended, destination);
    resultEl.append(el("h3", null, `Clipboard comparison: ${comparison.status}`));
    resultEl.append(el("p", "facts",
      `shared prefix ${comparison.prefixMatch} chars · shared suffix ${comparison.suffixMatch} chars`));
    resultEl.append(renderFindings(comparison.findings));
  }

  const details = el("details");
  details.append(el("summary", null, "JSON verdict"));
  details.append(el("pre", null, JSON.stringify(verdict, null, 2)));
  resultEl.append(details);
}

$("check").addEventListener("click", run);
destinationEl.addEventListener("keydown", (event) => {
  if (event.key === "Enter" && (event.metaKey || event.ctrlKey)) run();
});
for (const button of document.querySelectorAll("[data-example]")) {
  button.addEventListener("click", () => {
    destinationEl.value = button.dataset.example;
    intendedEl.value = "";
    run();
  });
}
