"""Mermaid: build diagrams from model data, and check diagram text.

Two checks exist because they catch different things and cost differently:

* `lint` is a small structural check in Python. It always runs. It knows the
  flowchart subset this repository generates, not the Mermaid grammar.
* `parse_with_mermaid` hands every diagram to the real Mermaid parser through
  Node (tools/mermaid-check). It runs when Node and that folder's packages
  are installed, and is reported as skipped when they are not.

Neither renders a diagram. Layout and how GitHub's own Mermaid version draws
the result are not checked by anything here.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import textwrap
from pathlib import Path

from tm import KILL_CHAIN, OUTCOMES, REPO_ROOT

NODE_TOOL = REPO_ROOT / "tools" / "mermaid-check"

# --- building --------------------------------------------------------------


def label(text: str, width: int = 30) -> str:
    """Text that is safe inside a quoted Mermaid label, wrapped with <br/>."""
    clean = " ".join(str(text).split())
    for bad, good in (('"', "'"), ("<", "("), (">", ")"), ("{", "("), ("}", ")"), ("|", "/"), ("#", ""), ("`", "'")):
        clean = clean.replace(bad, good)
    return "<br/>".join(textwrap.wrap(clean, width=width, break_long_words=False)) or " "


SHAPES = {"external": ('["', '"]'), "process": ('(["', '"])'), "store": ('[("', '")]')}


def dfd(model: dict) -> str:
    """Data-flow diagram: one subgraph per trust zone, one node per element."""
    lines = ["flowchart LR"]
    for boundary in model["boundaries"]:
        lines.append(f'  subgraph {boundary["id"]}["{label(boundary["id"] + " " + boundary["name"], 40)}"]')
        for element in model["elements"]:
            if element["boundary"] == boundary["id"]:
                left, right = SHAPES[element["type"]]
                lines.append(f'    {element["id"]}{left}{label(element["id"] + " " + element["name"], 24)}{right}')
        lines.append("  end")
    for flow in model["flows"]:
        lines.append(f'  {flow["from"]} -->|"{label(flow["id"] + " " + flow["label"], 26)}"| {flow["to"]}')
    return "\n".join(lines)


KILL_CHAIN_CLASSES = {
    "proceeds": "fill:#f8d7da,stroke:#842029,color:#000",
    "narrowed": "fill:#fff3cd,stroke:#997404,color:#000",
    "detected": "fill:#fff3cd,stroke:#997404,color:#000",
    "stopped": "fill:#d1e7dd,stroke:#0f5132,color:#000",
    "notreached": "fill:#e9ecef,stroke:#6c757d,color:#000,stroke-dasharray: 4 3",
    "notapplicable": "fill:#e9ecef,stroke:#6c757d,color:#000,stroke-dasharray: 4 3",
    "control": "fill:#cfe2ff,stroke:#084298,color:#000",
}
OUTCOME_WORDS = {
    "proceeds": "NO CONTROL",
    "narrowed": "NARROWED",
    "detected": "DETECTED",
    "stopped": "STOPPED",
    "not-reached": "not reached",
    "not-applicable": "not applicable",
}


def kill_chain(chain: dict) -> str:
    """One node per kill chain stage, coloured by outcome, with the control beside it."""
    lines = ["flowchart TD"]
    names = dict(KILL_CHAIN)
    classes: dict[str, list[str]] = {}
    previous = None
    for number, step in enumerate(chain["steps"], start=1):
        node = f"s{number}"
        outcome = step["outcome"]
        heading = f"{number}. {names[step['stage']]}: {OUTCOME_WORDS[outcome]}"
        lines.append(f'  {node}["{label(heading, 60)}<br/>{label(step["action"], 60)}"]')
        classes.setdefault(outcome.replace("-", ""), []).append(node)
        if previous:
            dashed = outcome in ("not-reached",) or chain["steps"][number - 2]["outcome"] == "stopped"
            lines.append(f"  {previous} {'-.->' if dashed else '-->'} {node}")
        if step.get("control"):
            control = f"c{number}"
            lines.append(f'  {control}{{{{"{label(step["threat"] + ": " + step["control"], 34)}"}}}}')
            lines.append(f"  {node} --- {control}")
            classes.setdefault("control", []).append(control)
        previous = node
    for name in sorted(classes):
        lines.append(f"  classDef {name} {KILL_CHAIN_CLASSES[name]};")
        lines.append(f"  class {','.join(classes[name])} {name};")
    return "\n".join(lines)


assert set(OUTCOME_WORDS) == set(OUTCOMES)

# --- reading diagrams out of Markdown --------------------------------------

FENCE = re.compile(r"^```mermaid\s*$")


def extract_blocks(markdown: str) -> list[tuple[int, str]]:
    """(line number of the opening fence, diagram text) for each ```mermaid block."""
    blocks, current, start = [], None, 0
    for number, line in enumerate(markdown.splitlines(), start=1):
        if current is None:
            if FENCE.match(line.strip()):
                current, start = [], number
        elif line.strip() == "```":
            blocks.append((start, "\n".join(current)))
            current = None
        else:
            current.append(line)
    if current is not None:
        blocks.append((start, "\n".join(current) + "\n<unterminated block>"))
    return blocks


# --- structural lint -------------------------------------------------------

DIAGRAM_TYPES = ("flowchart", "graph", "sequenceDiagram")
NODE_DEF = re.compile(r"^([A-Za-z][A-Za-z0-9_]*)\s*(\[\(|\(\[|\{\{|\[|\(|\{)")
EDGE = re.compile(
    r"^([A-Za-z][A-Za-z0-9_]*)\s*(-->|-\.->|---|==>)\s*(?:\|\"[^\"]*\"\|\s*)?([A-Za-z][A-Za-z0-9_]*)\s*$"
)
PAIRS = {"[": "]", "(": ")", "{": "}"}


def _strip_quoted(line: str) -> tuple[str, bool]:
    """Remove quoted text. Returns the rest and whether the quotes were balanced."""
    return re.sub(r'"[^"]*"', '""', line), line.count('"') % 2 == 0


def lint(text: str) -> list[str]:
    """Structural problems in one diagram. An empty list means none were found."""
    lines = [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("%%")]
    if not lines:
        return ["diagram is empty"]
    kind = lines[0].split()[0]
    if kind not in DIAGRAM_TYPES:
        return [f"first line '{lines[0]}' does not start with a diagram type this check knows ({', '.join(DIAGRAM_TYPES)})"]
    problems = []
    if "<unterminated block>" in lines:
        problems.append("the code fence is never closed")
    depth = 0
    declared: set[str] = set()
    referenced: list[tuple[int, str]] = []
    for number, line in enumerate(lines[1:], start=2):
        bare, balanced = _strip_quoted(line)
        if not balanced:
            problems.append(f"line {number}: unbalanced double quote")
            continue
        stack = []
        for char in bare:
            if char in PAIRS:
                stack.append(PAIRS[char])
            elif char in PAIRS.values():
                if not stack or stack.pop() != char:
                    stack = ["mismatch"]
                    break
        if stack:
            problems.append(f"line {number}: unbalanced brackets")
            continue
        if kind == "sequenceDiagram":
            continue
        word = bare.split()[0]
        if word == "subgraph":
            depth += 1
            match = NODE_DEF.match(bare[len("subgraph") :].strip())
            if match:
                declared.add(match.group(1))
        elif word == "end":
            depth -= 1
            if depth < 0:
                problems.append(f"line {number}: 'end' without a subgraph")
                depth = 0
        elif word in ("classDef", "class", "style", "linkStyle", "direction", "click"):
            continue
        else:
            edge = EDGE.match(line)
            node = NODE_DEF.match(bare)
            if edge:
                referenced += [(number, edge.group(1)), (number, edge.group(3))]
            elif node:
                declared.add(node.group(1))
            else:
                problems.append(f"line {number}: not a node, an edge or a known statement: {line[:60]}")
    if depth:
        problems.append(f"{depth} subgraph(s) are never closed with 'end'")
    if kind != "sequenceDiagram":
        for number, node in referenced:
            if node not in declared:
                problems.append(f"line {number}: edge uses '{node}', which is never declared as a node")
    return problems


# --- the real parser, through Node -----------------------------------------


def parser_available() -> tuple[bool, str]:
    if shutil.which("node") is None:
        return False, "Node.js is not on PATH"
    if not (NODE_TOOL / "node_modules" / "mermaid").is_dir():
        return False, "tools/mermaid-check/node_modules is missing (run `npm ci --ignore-scripts` in tools/mermaid-check)"
    return True, ""


def parse_with_mermaid(diagrams: list[dict]) -> dict:
    """Parse each {"name", "text"} with Mermaid itself. Returns the tool's JSON."""
    result = subprocess.run(
        ["node", str(NODE_TOOL / "check.mjs")],
        input=json.dumps(diagrams),
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=NODE_TOOL,
        check=False,
    )
    try:
        return json.loads(result.stdout)
    except ValueError:
        return {"error": (result.stderr or result.stdout or "no output").strip()[-400:]}
