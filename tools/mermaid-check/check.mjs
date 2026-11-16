// Parse Mermaid diagrams with Mermaid's own parser. Nothing is rendered.
//
//   node check.mjs < diagrams.json
//
// Input: a JSON array of { name, text }. Output: JSON
// { mermaid: "<version>", results: [{ name, ok, type | error }] }.
// Exit code 0 if every diagram parsed, 1 if any did not, 2 on bad input.
//
// Mermaid expects a browser. jsdom supplies a window and a document, which is
// enough for parsing: no layout runs, so no real browser is needed.

import { readFileSync } from "node:fs";
import { createRequire } from "node:module";

import { JSDOM } from "jsdom";

const dom = new JSDOM("<!doctype html><html><body></body></html>", { pretendToBeVisual: true });
globalThis.window = dom.window;
globalThis.document = dom.window.document;

const { default: mermaid } = await import("mermaid");
const { version } = createRequire(import.meta.url)("mermaid/package.json");
mermaid.initialize({ startOnLoad: false });

let diagrams;
try {
  diagrams = JSON.parse(readFileSync(0, "utf8"));
  if (!Array.isArray(diagrams)) {
    throw new Error("input is not an array");
  }
} catch (error) {
  console.error(`check.mjs: expected a JSON array of { name, text } on stdin: ${error.message}`);
  process.exit(2);
}

const results = [];
for (const { name, text } of diagrams) {
  try {
    const { diagramType } = await mermaid.parse(text);
    results.push({ name, ok: true, type: diagramType });
  } catch (error) {
    results.push({ name, ok: false, error: String(error?.message ?? error).split("\n").slice(0, 2).join(" ").slice(0, 200) });
  }
}

console.log(JSON.stringify({ mermaid: version, results }, null, 2));
process.exit(results.every((item) => item.ok) ? 0 : 1);
