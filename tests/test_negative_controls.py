"""The validator must reject each broken fixture, for the stated reason.

tests/fixtures/good/minimal passes. Each file in tests/fixtures/bad changes
one thing in it. If the validator accepted any of them, a passing run on the
real models would mean nothing.
"""

from __future__ import annotations

import pytest
from conftest import FIXTURES

from tm.checks import load_yaml
from tm.cli import evaluate
from tm.controls import apply_changes, run_controls

BAD = sorted((FIXTURES / "bad").glob("*.yaml"))


def failing(checks) -> dict[str, list[str]]:
    return {check.id: check.problems for check in checks if check.status == "fail"}


def rejected(name: str, good_model, fake_siblings, snapshot) -> dict[str, list[str]]:
    siblings, repos = fake_siblings
    spec = load_yaml(FIXTURES / "bad" / name)
    return failing(evaluate([apply_changes(good_model, spec["changes"])], repos, snapshot, siblings)[0])


def test_there_are_bad_fixtures():
    assert len(BAD) >= 10


def test_the_good_fixture_passes_every_check(good_model, fake_siblings, snapshot):
    siblings, repos = fake_siblings
    checks, stats = evaluate([good_model], repos, snapshot, siblings)
    assert failing(checks) == {}
    assert [check.status for check in checks] == ["pass"] * len(checks)
    assert stats["resolved"] == stats["total"] > 0


@pytest.mark.parametrize("path", BAD, ids=lambda path: path.stem)
def test_each_bad_fixture_is_rejected_by_the_expected_check_only(path, good_model, fake_siblings, snapshot):
    siblings, repos = fake_siblings
    spec = load_yaml(path)
    checks, _ = evaluate([apply_changes(good_model, spec["changes"])], repos, snapshot, siblings)
    failed = failing(checks)
    assert list(failed) == [spec["expect"]["check"]], f"{path.name}: failed checks were {list(failed)}"
    assert any(spec["expect"]["message"] in problem for problem in failed[spec["expect"]["check"]])


def test_a_fake_technique_id_is_rejected(good_model, fake_siblings, snapshot):
    problems = rejected("01-fake-technique.yaml", good_model, fake_siblings, snapshot)
    assert "T9999" in problems["attack"][0]


def test_a_dangling_evidence_pointer_is_rejected(good_model, fake_siblings, snapshot):
    problems = rejected("04-dangling-evidence.yaml", good_model, fake_siblings, snapshot)
    assert "src/no-such-file.js does not exist" in problems["evidence"][0]


def test_a_threat_with_no_status_is_rejected(good_model, fake_siblings, snapshot):
    problems = rejected("06-no-status.yaml", good_model, fake_siblings, snapshot)
    assert "M-01: no status" in problems["status"][0]


def test_a_technique_that_was_valid_in_older_releases_is_rejected(good_model, fake_siblings, snapshot):
    assert snapshot["techniques"]["T1562.008"]["retired"] is True
    problems = rejected("02-retired-technique.yaml", good_model, fake_siblings, snapshot)
    assert "revoked or deprecated" in problems["attack"][0]


def test_control_runner_reports_a_pass_for_every_fixture(fake_siblings, snapshot):
    siblings, repos = fake_siblings
    results = run_controls(FIXTURES, lambda models: evaluate(models, repos, snapshot, siblings)[0], parser_ready=False)
    statuses = {entry["status"] for entry in results if entry["expect_check"] != "mermaid-parser"}
    assert statuses == {"pass"}
    assert len(results) == len(BAD) + 3  # the good fixture and the two diagram checks


def test_control_runner_fails_when_the_validator_accepts_a_bad_fixture():
    """A validator that checks nothing must make the controls fail."""
    results = run_controls(FIXTURES, lambda models: [], parser_ready=False)
    bad = [entry for entry in results if entry["fixture"].startswith("bad/")]
    assert bad and all(entry["status"] == "fail" for entry in bad)


def test_control_is_skipped_not_passed_when_the_repository_is_absent(tmp_path, real_repos, snapshot):
    results = run_controls(FIXTURES, lambda models: evaluate(models, real_repos, snapshot, tmp_path)[0], parser_ready=False)
    evidence = [entry for entry in results if entry["expect_check"] == "evidence"]
    assert evidence and all(entry["status"] == "skip" for entry in evidence)
