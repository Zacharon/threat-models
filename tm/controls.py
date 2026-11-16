"""Negative controls: prove the validator can fail.

tests/fixtures/good/minimal/model.yaml is a small model that passes every
check. Each file in tests/fixtures/bad/ names one change to it and the check
that must then fail. A control passes only when the validator rejects the
changed model on that check with the expected message. A validator that
accepts one of them is broken, and the run fails.
"""

from __future__ import annotations

import copy
from pathlib import Path

from tm import mermaid
from tm.checks import Check, load_models, load_yaml

BAD_DIAGRAM = "bad-diagram.mmd"


def apply_changes(model: dict, changes: list[dict]) -> dict:
    """Return a copy of `model` with each {set|delete: [path...], value} applied."""
    changed = copy.deepcopy(model)
    for change in changes:
        path = change.get("set") or change.get("delete")
        target = changed
        for key in path[:-1]:
            target = target[key]
        if "delete" in change:
            del target[path[-1]]
        else:
            target[path[-1]] = copy.deepcopy(change["value"])
    return changed


def run_controls(fixtures: Path, evaluate, parser_ready: bool) -> list[dict]:
    """`evaluate(models)` returns the list of Check objects for those models."""
    results = []
    good = load_models(fixtures / "good")[0]

    failed = [check for check in evaluate([good]) if check.status == "fail"]
    results.append(
        {
            "fixture": "good/minimal",
            "expect_check": "none: this one must pass",
            "status": "fail" if failed else "pass",
            "seen": "; ".join(problem for check in failed for problem in check.problems)[:300] or "no problems",
        }
    )

    for path in sorted((fixtures / "bad").glob("*.yaml")):
        spec = load_yaml(path)
        expect = spec["expect"]
        checks: list[Check] = evaluate([apply_changes(good, spec["changes"])])
        target = next((check for check in checks if check.id == expect["check"]), None)
        entry = {"fixture": f"bad/{path.name}", "expect_check": expect["check"], "status": "fail", "seen": ""}
        if target is None:
            entry["seen"] = f"no check with id '{expect['check']}'"
        elif target.status == "skip":
            entry["status"] = "skip"
            entry["seen"] = "skipped: the modelled repository this fixture points at is not on disk"
        else:
            hits = [problem for problem in target.problems if expect["message"] in problem]
            others = [check.id for check in checks if check.status == "fail" and check.id != expect["check"]]
            if hits and not others:
                entry["status"] = "pass"
                entry["seen"] = hits[0][:300]
            elif hits:
                entry["seen"] = f"rejected, but other checks failed too: {', '.join(others)}"
            else:
                entry["seen"] = "accepted: the expected problem was not reported"
        results.append(entry)

    text = (fixtures / BAD_DIAGRAM).read_text(encoding="utf-8")
    problems = mermaid.lint(text)
    results.append(
        {
            "fixture": BAD_DIAGRAM,
            "expect_check": "mermaid-structure",
            "status": "pass" if problems else "fail",
            "seen": problems[0] if problems else "accepted: the broken diagram passed the structural check",
        }
    )
    parser_entry = {"fixture": BAD_DIAGRAM, "expect_check": "mermaid-parser", "status": "skip", "seen": "skipped: the Mermaid parser is not installed"}
    if parser_ready:
        outcome = mermaid.parse_with_mermaid([{"name": BAD_DIAGRAM, "text": text}])
        errors = [item for item in outcome.get("results", []) if not item["ok"]]
        parser_entry["status"] = "pass" if errors else "fail"
        parser_entry["seen"] = errors[0]["error"] if errors else "accepted: the broken diagram parsed"
    results.append(parser_entry)
    return results
