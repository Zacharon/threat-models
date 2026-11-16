"""Evidence pointers: resolved against git at a commit, skipped loudly when absent."""

from __future__ import annotations

import copy

from conftest import git

from tm.evidence import check_evidence


def test_pointers_are_read_at_the_pinned_commit_not_from_the_working_tree(good_model, fake_siblings):
    siblings, repos = fake_siblings
    readme = siblings / "secure-app" / "README.md"
    original = readme.read_bytes()
    try:
        readme.write_text("uncommitted edit\n", encoding="utf-8")
        check, stats = check_evidence([good_model], repos, siblings)
    finally:
        readme.write_bytes(original)
    assert check.status == "pass" and stats["failed"] == 0


def test_absent_repositories_are_a_skip_with_a_clear_message(good_model, real_repos, tmp_path):
    check, stats = check_evidence([good_model], real_repos, tmp_path)
    assert check.status == "skip"
    assert "SKIPPED" in check.detail and "not checked" in check.detail
    assert stats["skipped"] == stats["total"] > 0 and stats["resolved"] == 0


def test_require_siblings_turns_the_skip_into_a_failure(good_model, real_repos, tmp_path):
    check, _ = check_evidence([good_model], real_repos, tmp_path, require=True)
    assert check.status == "fail"
    assert "--require-siblings" in check.problems[0]


def test_a_commit_that_is_not_in_the_repository_is_a_failure(good_model, fake_siblings):
    siblings, _ = fake_siblings
    wrong = {"secure-app": {"commit": "0" * 40, "url": None}}
    check, stats = check_evidence([good_model], wrong, siblings)
    assert check.status == "fail"
    assert "is not in the repository on disk" in check.problems[0]
    assert stats["resolved"] == 0


def test_a_file_added_after_the_pinned_commit_does_not_resolve(good_model, fake_siblings, tmp_path):
    siblings, repos = fake_siblings
    clone = tmp_path / "secure-app"
    git(siblings, "clone", "-q", str(siblings / "secure-app"), str(clone))
    (clone / "later.txt").write_text("added later\n", encoding="utf-8")
    git(clone, "add", "later.txt")
    git(clone, "-c", "user.name=test", "-c", "user.email=test@example.invalid", "commit", "-q", "-m", "later")
    model = copy.deepcopy(good_model)
    model["threats"][0]["mitigations"][0]["evidence"] = [{"repo": "secure-app", "path": "later.txt"}]
    check, stats = check_evidence([model], repos, tmp_path)
    assert check.status == "fail" and "later.txt does not exist at commit" in check.problems[0]
    assert stats["repos"]["secure-app"]["head_is_pinned_commit"] is False
