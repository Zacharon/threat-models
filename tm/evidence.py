"""Resolve evidence pointers against the modelled repositories.

A pointer is {repo, path, contains?}. It resolves when the file exists in
that repository at the commit recorded in sources.yaml and, if `contains` is
given, the file holds that text. Files are read with `git show <commit>:<path>`,
so the answer does not depend on what is checked out or left uncommitted.

The modelled repositories are separate. When one is not on disk (as in CI),
its pointers are counted as skipped and the run says so.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

from tm.checks import Check, evidence_pointers


def _git(repo_dir: Path, *arguments: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-C", str(repo_dir), *arguments],
        capture_output=True,
        check=False,
    )


class RepoReader:
    """Reads files from one repository at one commit, with a cache."""

    def __init__(self, repo_dir: Path, commit: str) -> None:
        self.repo_dir = repo_dir
        self.commit = commit
        self._files: dict[str, str | None] = {}

    def present(self) -> bool:
        return (self.repo_dir / ".git").exists()

    def has_commit(self) -> bool:
        return _git(self.repo_dir, "cat-file", "-e", f"{self.commit}^{{commit}}").returncode == 0

    def head(self) -> str:
        result = _git(self.repo_dir, "rev-parse", "HEAD")
        return result.stdout.decode("ascii", "replace").strip() if result.returncode == 0 else ""

    def read(self, path: str) -> str | None:
        if path not in self._files:
            result = _git(self.repo_dir, "show", f"{self.commit}:{path}")
            self._files[path] = result.stdout.decode("utf-8", "replace") if result.returncode == 0 else None
        return self._files[path]


def check_evidence(models: list[dict], repos: dict, siblings: Path, require: bool = False) -> tuple[Check, dict]:
    """Resolve every pointer. Returns the check and per-repository numbers."""
    check = Check("evidence", "Evidence pointers resolve at the recorded commits")
    # `notes` and `head_is_pinned_commit` describe the checkouts on disk, not the
    # pinned inputs. They are shown in the run's output and left out of the
    # committed report (tm.cli.committed_record), so that a modelled repository
    # gaining commits does not change this repository's files.
    stats = {"total": 0, "resolved": 0, "skipped": 0, "failed": 0, "repos": {}, "notes": []}
    readers: dict[str, RepoReader | None] = {}
    notes: list[str] = []

    for name in sorted(repos):
        reader = RepoReader(siblings / name, repos[name]["commit"])
        entry = {"commit": repos[name]["commit"], "present": reader.present(), "commit_found": False, "head_is_pinned_commit": False}
        if not entry["present"]:
            readers[name] = None
            notes.append(f"{name} is not on disk")
        elif not reader.has_commit():
            readers[name] = None
            check.problems.append(f"{name}: commit {repos[name]['commit'][:12]} is not in the repository on disk")
        else:
            entry["commit_found"] = True
            entry["head_is_pinned_commit"] = reader.head() == repos[name]["commit"]
            if not entry["head_is_pinned_commit"]:
                stats["notes"].append(f"{name} is checked out at a later commit than the pinned one; its pointers were read at the pinned commit")
            readers[name] = reader
        stats["repos"][name] = entry

    for model in models:
        for where, pointer in evidence_pointers(model):
            if not isinstance(pointer, dict) or pointer.get("repo") not in repos:
                continue  # reported by the status and findings checks
            stats["total"] += 1
            repo, path = pointer["repo"], str(pointer.get("path", ""))
            reader = readers.get(repo)
            label = f"{model.get('id', '?')}: {where}: {repo}/{path}"
            if reader is None:
                if stats["repos"][repo]["present"]:
                    stats["failed"] += 1
                else:
                    stats["skipped"] += 1
                continue
            text = reader.read(path)
            if text is None:
                stats["failed"] += 1
                check.problems.append(f"{label} does not exist at commit {reader.commit[:12]}")
            elif pointer.get("contains") and str(pointer["contains"]) not in text:
                stats["failed"] += 1
                check.problems.append(f"{label} exists but does not contain: {pointer['contains']}")
            else:
                stats["resolved"] += 1

    summary = f"{stats['resolved']} of {stats['total']} pointers resolved"
    if stats["skipped"]:
        summary += f", {stats['skipped']} skipped because the repository is not on disk"
    check.detail = "; ".join([summary, *notes])
    if check.problems:
        check.status = "fail"
    elif stats["skipped"] and require:
        check.status = "fail"
        check.problems.append("--require-siblings was given and at least one modelled repository is not on disk")
    elif stats["resolved"] == 0:
        check.status = "skip"
        check.detail = (
            f"SKIPPED: none of the modelled repositories is on disk under {siblings.as_posix()}, "
            f"so {stats['total']} pointers were not checked. Put them next to this repository or pass --siblings"
        )
    return check, stats
