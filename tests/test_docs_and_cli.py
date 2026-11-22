"""Generated Markdown cannot drift from the YAML, and the command line tells the truth."""

from __future__ import annotations

import json
import re

import pytest
from conftest import ROOT

from tm import cli, render
from tm.checks import LoadError


def by_id(result: dict) -> dict:
    return {check["id"]: check for check in result["checks"]}


@pytest.fixture(scope="module")
def check_run() -> dict:
    """One read-only run of the real repository, shared by the tests below."""
    return cli.run(write=False)


def test_committed_markdown_matches_the_models(check_run):
    docs = by_id(check_run)["docs"]
    assert docs["status"] == "pass", docs["problems"]
    assert check_run["run"] == {"wrote_files": False, "rewritten": [], "report_written": False}


def test_the_whole_run_passes_and_says_what_it_skipped(check_run):
    assert check_run["verdict"] == "pass"
    failed = [check["id"] for check in check_run["checks"] if check["status"] == "fail"]
    assert failed == []
    skipped = [check["id"] for check in check_run["checks"] if check["status"] == "skip"]
    assert set(skipped) <= {"evidence", "mermaid-parser"}
    for check_id in skipped:
        assert check_id in check_run["skipped"]
        assert by_id(check_run)[check_id]["detail"].startswith("SKIPPED")


def test_rendering_is_deterministic(real_models, real_repos, snapshot):
    for model in real_models:
        assert render.render_model(model, real_repos, snapshot) == render.render_model(model, real_repos, snapshot)
    assert render.render_findings(real_models, real_repos) == render.render_findings(real_models, real_repos)


def test_a_changed_model_makes_the_check_fail(repo_copy, tmp_path):
    """Drift control: edit the YAML, do not regenerate, and --check must fail."""
    path = repo_copy / "models" / "secure-app" / "model.yaml"
    text = path.read_text(encoding="utf-8")
    assert "status: mitigated" in text
    path.write_text(text.replace("likelihood: 3", "likelihood: 2", 1), encoding="utf-8", newline="\n")
    result = cli.run(root=repo_copy, siblings=tmp_path, write=False)
    docs = by_id(result)["docs"]
    assert docs["status"] == "fail"
    assert any("models/secure-app/README.md differs" in problem for problem in docs["problems"])
    assert result["verdict"] == "fail"


def test_a_hand_edited_generated_file_makes_the_check_fail(repo_copy, tmp_path):
    path = repo_copy / "FINDINGS.md"
    path.write_text(path.read_text(encoding="utf-8").replace("Severity: High", "Severity: Low", 1), encoding="utf-8", newline="\n")
    result = cli.run(root=repo_copy, siblings=tmp_path, write=False)
    assert by_id(result)["docs"]["problems"] == ["FINDINGS.md differs from what the models generate. Run `python demo.py` and commit the result"]


def test_writing_repairs_the_drift_and_leaves_the_report_alone_without_siblings(repo_copy, tmp_path):
    report = (repo_copy / "reports" / "validation.json").read_bytes()
    path = repo_copy / "FINDINGS.md"
    path.write_text("stale\n", encoding="utf-8")
    result = cli.run(root=repo_copy, siblings=tmp_path, write=True)
    assert result["run"]["rewritten"] == ["FINDINGS.md"]
    assert result["run"]["report_written"] is False
    assert (repo_copy / "reports" / "validation.json").read_bytes() == report
    assert cli.run(root=repo_copy, siblings=tmp_path, write=False)["verdict"] == "pass"


def test_a_model_that_fails_validation_is_not_rendered(repo_copy, tmp_path):
    path = repo_copy / "models" / "secure-pipeline" / "model.yaml"
    path.write_text(path.read_text(encoding="utf-8").replace("status: gap", "status: fine", 1), encoding="utf-8", newline="\n")
    before = (repo_copy / "models" / "secure-pipeline" / "README.md").read_bytes()
    result = cli.run(root=repo_copy, siblings=tmp_path, write=True)
    assert result["verdict"] == "fail"
    assert by_id(result)["status"]["status"] == "fail"
    assert by_id(result)["docs"]["status"] == "skip"
    assert (repo_copy / "models" / "secure-pipeline" / "README.md").read_bytes() == before


def test_missing_input_is_exit_code_2_with_a_plain_message(repo_copy, tmp_path, monkeypatch, capsys):
    (repo_copy / "sources.yaml").unlink()
    with pytest.raises(LoadError, match="sources.yaml not found"):
        cli.run(root=repo_copy, siblings=tmp_path, write=False)
    monkeypatch.setattr(cli, "run", lambda **_: (_ for _ in ()).throw(LoadError("sources.yaml not found")))
    assert cli.main(["--check"]) == 2
    assert "error: sources.yaml not found" in capsys.readouterr().err


def test_json_and_text_output_come_from_the_same_result(capsys):
    assert cli.main(["--check", "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert cli.main(["--check"]) == 0
    text = capsys.readouterr().out
    assert f"Verdict: {result['verdict'].upper()}" in text
    for check in result["checks"]:
        assert check["name"] in text
    for model in result["models"]:
        assert f"{model['id']}: {model['threats']} threats" in text
    assert result["attack"]["version"] in text


def test_exit_code_is_1_when_a_check_fails(monkeypatch, capsys):
    failing = {
        "verdict": "fail",
        "attack": {"matrix": "Enterprise ATT&CK", "version": "0", "technique_count": 0},
        "models": [],
        "checks": [{"id": "status", "name": "status", "status": "fail", "detail": "", "problems": ["threat X-01: no status"]}],
        "negative_controls": [],
        "skipped": [],
        "run": {"wrote_files": False, "rewritten": [], "report_written": False},
    }
    monkeypatch.setattr(cli, "run", lambda **_: failing)
    assert cli.main(["--check"]) == 1
    out = capsys.readouterr().out
    assert "FAIL  status" in out and "threat X-01: no status" in out and "Verdict: FAIL" in out


def test_readme_numbers_block_is_generated_from_the_models(real_models, snapshot):
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    block = readme.split("<!-- BEGIN GENERATED: numbers -->")[1].split("<!-- END GENERATED: numbers -->")[0]
    last_run = json.loads((ROOT / "reports" / "validation.json").read_text(encoding="utf-8"))
    assert block.strip() == render.render_numbers(real_models, snapshot, last_run).strip()
    total = sum(len(model["threats"]) for model in real_models)
    assert re.search(rf"\| \*\*All\*\* \| {total} \|", block)


def test_committed_report_shows_a_passing_run_with_every_pointer_resolved():
    report = json.loads((ROOT / "reports" / "validation.json").read_text(encoding="utf-8"))
    assert report["verdict"] == "pass"
    evidence = report["evidence"]
    assert evidence["resolved"] == evidence["total"] and evidence["failed"] == 0 and evidence["skipped"] == 0
    assert all(control["status"] == "pass" for control in report["negative_controls"])
    assert "run" not in report  # what a run rewrote is not part of the committed record
    # Nothing that depends on other repositories' checkouts is committed.
    assert "notes" not in evidence
    assert all("head_is_pinned_commit" not in entry for entry in evidence["repos"].values())


def test_committed_report_matches_a_fresh_run_when_the_repositories_are_present(real_siblings, real_models):
    report = json.loads((ROOT / "reports" / "validation.json").read_text(encoding="utf-8"))
    fresh = cli.committed_record(cli.run(siblings=real_siblings, write=False))
    assert fresh["evidence"] == report["evidence"]
    assert fresh["models"] == report["models"]
    assert fresh == report


def test_a_modelled_repository_gaining_a_commit_does_not_change_the_committed_record(good_model, fake_siblings, tmp_path, snapshot):
    """Negative control for churn: the checkout moves, the record must not."""
    from conftest import git

    from tm.evidence import check_evidence

    siblings, repos = fake_siblings
    _, before = check_evidence([good_model], repos, siblings)
    clone = tmp_path / "secure-app"
    git(siblings, "clone", "-q", str(siblings / "secure-app"), str(clone))
    (clone / "later.txt").write_text("a later commit\n", encoding="utf-8")
    git(clone, "add", "later.txt")
    git(clone, "-c", "user.name=test", "-c", "user.email=test@example.invalid", "commit", "-q", "-m", "later")
    _, after = check_evidence([good_model], repos, tmp_path)
    assert before["repos"]["secure-app"]["head_is_pinned_commit"] is True
    assert after["repos"]["secure-app"]["head_is_pinned_commit"] is False
    assert after["notes"] and not before["notes"]

    def record(stats):
        return cli.committed_record({"evidence": stats})["evidence"]

    assert record(before) == record(after)


def test_replace_block_refuses_a_readme_without_markers():
    with pytest.raises(ValueError, match="no 'numbers' block markers"):
        render.replace_block("# no markers here\n", "numbers", "x")


def test_a_file_cited_twice_is_listed_once():
    """Two pointers into one file (different quoted text) name the file once.

    Before this was fixed, FINDINGS.md printed lines such as
    "`secure-pipeline/README.md`, `secure-pipeline/README.md`".
    """
    repos = {"secure-app": {"commit": "0" * 40, "url": None}}
    pointers = [
        {"repo": "secure-app", "path": "README.md", "contains": "first"},
        {"repo": "secure-app", "path": "src/a.js", "contains": "x"},
        {"repo": "secure-app", "path": "README.md", "contains": "second"},
        {"repo": "secure-app", "path": "test/a.test.js", "contains": "y", "label": "test"},
    ]
    assert render.pointer_list(pointers, repos) == (
        "`secure-app/README.md`, `secure-app/src/a.js`, `secure-app/test/a.test.js` (test)"
    )
    threat = {"status": "mitigated", "mitigations": [{"control": "A control.", "evidence": pointers}]}
    assert render.mitigation_cell(threat, repos).count("`secure-app/README.md`") == 1
    # Two labels on one file stay on its one citation (review of 2026-11-21).
    labelled = [
        {"repo": "secure-app", "path": "test/a.test.js", "contains": "x", "label": "test"},
        {"repo": "secure-app", "path": "test/a.test.js", "contains": "y", "label": "regression test"},
        {"repo": "secure-app", "path": "test/a.test.js", "contains": "z"},
    ]
    assert render.pointer_list(labelled, repos) == "`secure-app/test/a.test.js` (test, regression test)"


def test_generated_finding_lists_repeat_no_file():
    text = (ROOT / "FINDINGS.md").read_text(encoding="utf-8")
    for line in text.splitlines():
        if line.startswith(("- Where it can be seen: ", "- What shows it: ")):
            items = line.split(": ", 1)[1].split(", ")
            assert len(items) == len(set(items)), line
