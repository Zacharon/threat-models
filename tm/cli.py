"""Validate the models, regenerate the Markdown, report.

    python demo.py                 validate, rewrite generated Markdown, write reports/
    python demo.py --check         validate, change nothing, fail if generated Markdown is stale
    python demo.py --json          the same result as JSON

Exit codes: 0 everything passed, 1 a check or a negative control failed,
2 the run could not start (a missing or unreadable input).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from tm import REPO_ROOT, mermaid, render
from tm.checks import (
    Check,
    LoadError,
    check_attack,
    check_findings,
    check_kill_chains,
    check_status,
    check_stride,
    check_structure,
    load_attack,
    load_models,
    load_sources,
    make_check,
)
from tm.controls import run_controls
from tm.evidence import check_evidence

SIBLINGS_ENV = "THREAT_MODELS_SIBLINGS"
README_BLOCKS = ("numbers", "index", "findings")


def evaluate(models: list[dict], repos: dict, snapshot: dict, siblings: Path, require_siblings: bool = False) -> tuple[list[Check], dict]:
    """Run every model check. Returns the checks and the evidence numbers."""
    count = len(models)
    structure = [p for model in models for p in check_structure(model, repos)]
    checks = [make_check("structure", "Models are complete and every reference resolves", structure, f"{count} model(s)")]
    per_model = (
        ("status", "Every threat has a status, and every mitigation has evidence or is marked a gap", lambda m: check_status(m, repos)),
        ("stride", "STRIDE categories are valid for the element they are put on", check_stride),
        ("attack", f"ATT&CK ids exist in the pinned {snapshot['version']} snapshot, with the right names", lambda m: check_attack(m, snapshot)),
        ("kill-chains", "Kill chains have seven ordered stages and controls backed by threat rows", check_kill_chains),
    )
    for check_id, name, function in per_model:
        problems = [p for model in models for p in function(model)]
        checks.append(make_check(check_id, name, problems, f"{count} model(s)"))
    checks.append(make_check("findings", "Findings are complete, ranked and tied to threats", check_findings(models, repos), f"{count} model(s)"))
    evidence, stats = check_evidence(models, repos, siblings, require_siblings)
    checks.append(evidence)
    return checks, stats


def generated_files(root: Path, models: list[dict], repos: dict, snapshot: dict, last_run: dict | None) -> dict[str, str]:
    """Relative path -> text for every generated Markdown file."""
    files = {f"models/{model['id']}/README.md": render.render_model(model, repos, snapshot) for model in models}
    files["FINDINGS.md"] = render.render_findings(models, repos)
    readme = (root / "README.md").read_text(encoding="utf-8")
    readme = render.replace_block(readme, "numbers", render.render_numbers(models, snapshot, last_run))
    readme = render.replace_block(readme, "index", render.render_index(models, repos))
    readme = render.replace_block(readme, "findings", render.render_findings_summary(models))
    files["README.md"] = readme
    return files


def read_text(path: Path) -> str | None:
    return path.read_text(encoding="utf-8") if path.is_file() else None


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def run(
    root: Path = REPO_ROOT,
    siblings: Path | None = None,
    write: bool = True,
    require_siblings: bool = False,
    require_parser: bool = False,
) -> dict:
    """The whole run. Text and JSON output are both made from what this returns."""
    siblings = siblings or Path(os.environ.get(SIBLINGS_ENV) or root.parent)
    repos = load_sources(root / "sources.yaml")
    snapshot = load_attack(root / "data" / "attack" / "enterprise-techniques.json")
    models = load_models(root / "models")

    checks, stats = evaluate(models, repos, snapshot, siblings, require_siblings)
    models_ok = all(check.status != "fail" for check in checks if check.id != "evidence")
    evidence_ran = checks[-1].status != "skip"

    committed = read_text(root / "reports" / "validation.json")
    last_run = {"evidence": stats} if evidence_ran else (json.loads(committed) if committed else None)

    rewritten: list[str] = []
    docs = Check("docs", "Generated Markdown matches the models")
    diagrams: list[dict] = []
    if not models_ok:
        docs.status, docs.detail = "skip", "SKIPPED: the models did not validate, so nothing was rendered"
    else:
        files = generated_files(root, models, repos, snapshot, last_run)
        stale = [path for path, text in files.items() if read_text(root / path) != text]
        if write:
            for path in stale:
                write_text(root / path, files[path])
            rewritten = stale
            docs.detail = f"{len(files)} generated files are in sync with the models"
        elif stale:
            docs.status = "fail"
            docs.detail = f"{len(stale)} of {len(files)} generated files are stale"
            docs.problems = [f"{path} differs from what the models generate. Run `python demo.py` and commit the result" for path in stale]
        else:
            docs.detail = f"{len(files)} generated files are in sync with the models"
        for path, text in files.items():
            diagrams += [{"name": f"{path}:{line}", "text": block} for line, block in mermaid.extract_blocks(text)]
    for extra in ("DIRECTION.md",):
        text = read_text(root / extra)
        if text:
            diagrams += [{"name": f"{extra}:{line}", "text": block} for line, block in mermaid.extract_blocks(text)]
    checks.append(docs)

    lint_problems = [f"{diagram['name']}: {problem}" for diagram in diagrams for problem in mermaid.lint(diagram["text"])]
    checks.append(make_check("mermaid-structure", "Mermaid diagrams pass the structural check", lint_problems, f"{len(diagrams)} diagram(s)"))

    parser = Check("mermaid-parser", "Mermaid diagrams parse with the Mermaid parser")
    parser_ready, reason = mermaid.parser_available()
    if not parser_ready:
        parser.status = "fail" if require_parser else "skip"
        parser.detail = f"SKIPPED: {reason}. The diagrams were not parsed by Mermaid in this run"
        if require_parser:
            parser.problems = [f"--require-mermaid-parser was given, but {reason}"]
    else:
        outcome = mermaid.parse_with_mermaid(diagrams)
        if "error" in outcome:
            parser.status, parser.problems = "fail", [f"the parser tool failed: {outcome['error']}"]
        else:
            parser.problems = [f"{item['name']}: {item['error']}" for item in outcome["results"] if not item["ok"]]
            parser.status = "fail" if parser.problems else "pass"
            parser.detail = f"{len(outcome['results'])} diagram(s), mermaid {outcome['mermaid']}"
    checks.append(parser)

    fixtures = root / "tests" / "fixtures"
    controls = run_controls(fixtures, lambda fixture_models: evaluate(fixture_models, repos, snapshot, siblings)[0], parser_ready)

    failed = [check for check in checks if check.status == "fail"]
    controls_failed = [control for control in controls if control["status"] == "fail"]
    result = {
        "verdict": "fail" if failed or controls_failed else "pass",
        "attack": {key: snapshot[key] for key in ("matrix", "version", "source_url", "source_sha256", "retrieved", "technique_count")},
        "models": [{"id": model["id"], "repo": model["repo"], **render.model_counts(model)} for model in models] if models_ok else [],
        "evidence": stats,
        "checks": [check.as_dict() for check in checks],
        "negative_controls": controls,
        "skipped": [check.id for check in checks if check.status == "skip"] + [f"control {c['fixture']} ({c['expect_check']})" for c in controls if c["status"] == "skip"],
    }
    report_written = False
    if write and models_ok and evidence_ran:
        record = committed_record(result)
        write_text(root / "reports" / "validation.json", json.dumps(record, indent=2, ensure_ascii=False) + "\n")
        write_text(root / "reports" / "validation.md", render.render_report(record))
        report_written = True
    result["run"] = {"wrote_files": write, "rewritten": rewritten, "report_written": report_written}
    return result


def committed_record(result: dict) -> dict:
    """What reports/ keeps: the result minus anything that depends on the state of other checkouts.

    Whether a modelled repository is checked out at its pinned commit, and the
    notes saying so, change whenever that repository gains a commit. Pointers
    are read at the pinned commit either way, so the outcome does not change,
    and the committed report should not either.
    """
    record = json.loads(json.dumps({key: value for key, value in result.items() if key != "run"}))
    record["evidence"].pop("notes", None)
    for entry in record["evidence"]["repos"].values():
        entry.pop("head_is_pinned_commit", None)
    return record


def text_report(result: dict) -> str:
    marks = {"pass": "PASS", "fail": "FAIL", "skip": "SKIP"}
    lines = [f"ATT&CK: {result['attack']['matrix']} {result['attack']['version']} ({result['attack']['technique_count']} ids in the snapshot)", ""]
    for model in result["models"]:
        status = ", ".join(f"{count} {name}" for name, count in model["by_status"].items() if count)
        lines.append(
            f"{model['id']}: {model['threats']} threats ({status}), {model['techniques']} techniques, "
            f"{model['kill_chains']} kill chains, {model['evidence_pointers']} evidence pointers, {model['findings']} findings"
        )
    lines += ["", "Checks"]
    for check in result["checks"]:
        lines.append(f"  {marks[check['status']]}  {check['name']}: {check['detail']}")
        lines += [f"        - {problem}" for problem in check["problems"]]
        if check["id"] == "evidence":
            lines += [f"        note: {note}" for note in result.get("evidence", {}).get("notes", [])]
    lines += ["", "Negative controls (each fixture must be rejected by the named check)"]
    for control in result["negative_controls"]:
        lines.append(f"  {marks[control['status']]}  {control['fixture']} -> {control['expect_check']}: {control['seen']}")
    run = result["run"]
    lines.append("")
    if run["wrote_files"]:
        lines.append(f"Rewrote: {', '.join(run['rewritten']) or 'nothing, the generated Markdown was already current'}")
        lines.append(
            "Wrote reports/validation.json and reports/validation.md"
            if run["report_written"]
            else "Did not write reports/: the evidence check did not run, so the committed report was left as it is"
        )
    if result["skipped"]:
        lines.append(f"NOT CHECKED in this run: {', '.join(result['skipped'])}")
    lines.append(f"Verdict: {result['verdict'].upper()}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="demo.py", description="Validate the threat models and regenerate their Markdown.")
    parser.add_argument("--check", action="store_true", help="write nothing; fail if generated Markdown is stale")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    parser.add_argument(
        "--siblings",
        help=f"folder that holds the modelled repositories (default: ${SIBLINGS_ENV}, or the folder above this repository)",
    )
    parser.add_argument("--require-siblings", action="store_true", help="fail, instead of skipping, when a modelled repository is not on disk")
    parser.add_argument("--require-mermaid-parser", action="store_true", help="fail, instead of skipping, when the Mermaid parser is not installed")
    args = parser.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    try:
        result = run(
            siblings=Path(args.siblings) if args.siblings else None,
            write=not args.check,
            require_siblings=args.require_siblings,
            require_parser=args.require_mermaid_parser,
        )
    except (LoadError, ValueError) as error:
        if args.json:
            print(json.dumps({"verdict": "error", "error": str(error)}, indent=2))
        else:
            print(f"error: {error}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, ensure_ascii=False) if args.json else text_report(result))
    return 0 if result["verdict"] == "pass" else 1
