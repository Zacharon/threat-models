"""The real models."""

from __future__ import annotations

from tm import SEVERITIES, STATUSES, risk
from tm.checks import evidence_pointers, technique_uses
from tm.cli import evaluate
from tm.render import all_findings


def test_the_three_systems_are_modelled(real_models):
    assert [model["id"] for model in real_models] == ["cloud-baseline", "secure-app", "secure-pipeline"]


def test_real_models_pass_every_check_that_needs_no_other_repository(real_models, real_repos, snapshot, tmp_path):
    checks, _ = evaluate(real_models, real_repos, snapshot, tmp_path)
    assert {check.id: check.problems for check in checks if check.status == "fail"} == {}
    assert [check.id for check in checks if check.status == "skip"] == ["evidence"]


def test_every_evidence_pointer_resolves_at_the_pinned_commits(real_models, real_repos, snapshot, real_siblings):
    checks, stats = evaluate(real_models, real_repos, snapshot, real_siblings, require_siblings=True)
    assert checks[-1].id == "evidence" and checks[-1].problems == []
    assert stats["resolved"] == stats["total"] > 100
    assert all(entry["commit_found"] for entry in stats["repos"].values())


def test_every_threat_has_a_status_and_a_reasoned_rating(real_models):
    for model in real_models:
        for threat in model["threats"]:
            assert threat["status"] in STATUSES
            assert risk(threat["likelihood"], threat["impact"])[1] in ("High", "Medium", "Low")
            assert len(threat["rationale"]) > 40, threat["id"]


def test_every_mitigation_has_evidence_and_every_gap_has_a_finding(real_models):
    for model in real_models:
        findings = {finding["id"] for finding in model["findings"]}
        for threat in model["threats"]:
            for mitigation in threat.get("mitigations") or []:
                assert mitigation["evidence"], threat["id"]
            if threat["status"] == "gap":
                assert not threat.get("mitigations") and threat["finding"] in findings


def test_every_model_has_a_mitigated_row_and_a_row_that_is_not(real_models):
    """A model that is all green or all red was not thought about."""
    for model in real_models:
        statuses = {threat["status"] for threat in model["threats"]}
        assert "mitigated" in statuses and statuses & {"gap", "partial"}, model["id"]


def test_every_technique_used_is_current_in_the_snapshot(real_models, snapshot):
    used = {technique for model in real_models for technique in technique_uses(model)}
    assert len(used) > 15
    for technique in used:
        assert snapshot["techniques"][technique]["retired"] is False, technique


def test_each_model_has_one_or_two_kill_chains_and_shows_a_stage_with_no_control(real_models):
    for model in real_models:
        outcomes = [[step["outcome"] for step in chain["steps"]] for chain in model["kill_chains"]]
        assert 1 <= len(outcomes) <= 2
        assert any("proceeds" in chain for chain in outcomes), model["id"]


def test_findings_are_ranked_most_serious_first(real_models):
    pairs = all_findings(real_models)
    assert [finding["rank"] for _, finding in pairs] == list(range(1, len(pairs) + 1))
    order = [SEVERITIES.index(finding["severity"]) for _, finding in pairs]
    assert order == sorted(order)


def test_pointers_use_only_the_modelled_repositories(real_models, real_repos):
    for model in real_models:
        for _, pointer in evidence_pointers(model):
            assert pointer["repo"] in real_repos
            assert not pointer["path"].startswith("/") and "\\" not in pointer["path"]
