"""The ATT&CK snapshot, the workflow, and what must and must not be in committed files."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import subprocess

from conftest import ROOT

# --- ATT&CK snapshot -------------------------------------------------------


def load_builder():
    spec = importlib.util.spec_from_file_location("build_attack_snapshot", ROOT / "tools" / "build_attack_snapshot.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_snapshot_records_its_version_and_source(snapshot):
    assert re.fullmatch(r"\d+\.\d+", snapshot["version"])
    assert snapshot["source_url"].startswith("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/")
    assert snapshot["source_url"].endswith(f"enterprise-attack-{snapshot['version']}.json")
    assert re.fullmatch(r"[0-9a-f]{64}", snapshot["source_sha256"])
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", snapshot["retrieved"])
    assert snapshot["technique_count"] == len(snapshot["techniques"]) > 500


def test_snapshot_entries_have_the_fields_the_validator_reads(snapshot):
    for technique, entry in snapshot["techniques"].items():
        assert re.fullmatch(r"T\d{4}(\.\d{3})?", technique)
        assert entry["name"] and isinstance(entry["retired"], bool) and isinstance(entry["tactics"], list)


def test_snapshot_builder_reads_ids_names_tactics_and_retirement(tmp_path):
    def pattern(external_id, name, **extra):
        return {
            "type": "attack-pattern",
            "name": name,
            "external_references": [{"source_name": "mitre-attack", "external_id": external_id}],
            "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "impact"}],
            **extra,
        }

    bundle = {
        "objects": [
            {"type": "x-mitre-collection", "x_mitre_version": "99.9"},
            pattern("T0001", "Current"),
            pattern("T0002", "Revoked", revoked=True),
            pattern("T0003", "Deprecated", x_mitre_deprecated=True),
            {"type": "attack-pattern", "name": "From another source", "external_references": [{"source_name": "capec", "external_id": "CAPEC-1"}]},
            {"type": "malware", "name": "Not a technique"},
        ]
    }
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps(bundle), encoding="utf-8")
    built = load_builder().build(path, "2026-01-01")
    assert built["version"] == "99.9"
    assert built["source_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    assert built["techniques"] == {
        "T0001": {"name": "Current", "tactics": ["impact"], "retired": False},
        "T0002": {"name": "Revoked", "tactics": ["impact"], "retired": True},
        "T0003": {"name": "Deprecated", "tactics": ["impact"], "retired": True},
    }


# --- workflow --------------------------------------------------------------

WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"


def test_every_action_is_pinned_to_a_commit_with_a_version_comment():
    uses = re.findall(r"^\s*-?\s*uses:\s*(\S+)(.*)$", WORKFLOW.read_text(encoding="utf-8"), flags=re.MULTILINE)
    assert len(uses) >= 3
    for reference, rest in uses:
        assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", reference), reference
        assert re.search(r"#\s*v\d+\.\d+\.\d+", rest), f"{reference} has no version comment"


def test_workflow_token_is_read_only_and_no_dangerous_trigger_is_used():
    text = WORKFLOW.read_text(encoding="utf-8")
    assert re.search(r"^permissions:\n  contents: read\n", text, flags=re.MULTILINE)
    assert text.count("permissions:") == 1
    assert "pull_request_target" not in text
    assert "secrets." not in text
    assert "persist-credentials: false" in text
    assert "timeout-minutes:" in text
    assert "continue-on-error" not in text and "|| true" not in text


def test_workflow_runs_the_same_entry_points_as_a_laptop():
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "python demo.py --check --require-mermaid-parser" in text
    assert "python -m pytest" in text
    assert "pip install --require-hashes -r requirements.txt" in text
    assert "npm ci --ignore-scripts" in text


# --- committed files -------------------------------------------------------


def tracked_files() -> list:
    listed = subprocess.run(["git", "-C", str(ROOT), "ls-files", "--cached", "--others", "--exclude-standard"], capture_output=True, text=True, check=True)
    return [ROOT / line for line in listed.stdout.splitlines() if (ROOT / line).is_file()]


# Words that would mean a machine path or a private project leaked into a file.
# They are built from pieces so that this file does not match itself.
FORBIDDEN = [
    re.compile(pattern)
    for pattern in (
        r"(?<![A-Za-z])[A-Z]:\\\\?[A-Za-z]",  # a drive letter and a backslash
        "Us" + "ers[\\\\/]",
        "za" + "cha",
        "AE" + "OS",
        "Obsi" + "dian",
        "_to" + "ols",
        r"\bva" + r"ult\b",
        "App" + "Data",
    )
]
EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
ALLOWED_EMAILS = {"noreply@anthropic.com", "113211893+Zacharon@users.noreply.github.com", "test@example.invalid"}
# package-lock.json is npm's record of third-party packages. It holds package names
# such as "@types/..." and registry metadata, and is not text written here.
NOT_OUR_TEXT = {"tools/mermaid-check/package-lock.json"}


def test_no_machine_path_private_name_or_stray_email_in_any_file():
    files = tracked_files()
    assert len(files) > 30
    problems = []
    for path in files:
        relative = path.relative_to(ROOT).as_posix()
        if relative in NOT_OUR_TEXT:
            continue
        text = path.read_text(encoding="utf-8")
        for pattern in FORBIDDEN:
            match = pattern.search(text)
            if match:
                problems.append(f"{relative}: {match.group(0)!r}")
        for email in EMAIL.findall(text):
            if email not in ALLOWED_EMAILS and not email.endswith((".json", ".md", ".yaml", ".py")):
                problems.append(f"{relative}: email {email}")
    assert problems == []


def test_generated_files_and_reports_hold_no_dates_or_times():
    """Regenerating must not churn the diff."""
    stamp = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}|\d{2}:\d{2}:\d{2}")
    for name in ("FINDINGS.md", "reports/validation.json", "reports/validation.md", *[f"models/{d.name}/README.md" for d in (ROOT / "models").iterdir()]):
        assert not stamp.search((ROOT / name).read_text(encoding="utf-8")), name


def test_readme_says_what_it_must_and_makes_no_inflated_claim():
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    for required in (
        "An AI agent",
        "not yet run on GitHub",
        "No penetration test",
        "No live system",
        "is not deployed",
        "has not been applied",
        "synthetic",
        "```mermaid",
        "DIRECTION.md",
    ):
        assert required in text, required
    lowered = text.lower()
    for banned in ("production-ready", "enterprise-grade", "blazing", "robust", "seamless", "compliant", "—"):
        assert banned not in lowered, banned
    assert "badge" not in lowered and "shields.io" not in lowered


def test_direction_has_the_six_sections_and_the_exact_corrections_notice():
    text = (ROOT / "DIRECTION.md").read_text(encoding="utf-8")
    headings = re.findall(r"^## (\d)\. ", text, flags=re.MULTILINE)
    assert headings == ["1", "2", "3", "4", "5", "6"]
    assert (
        "> **Status: no owner review of this code yet.** This repository was built by an AI agent from the brief "
        "above in one autonomous run. Entries below are real or absent. The owner adds entries as they review."
    ) in text
    assert "Threat Model Repository: Create a GitHub repo with Mermaid diagrams" in text


def test_license_is_mit_with_the_owner():
    text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert text.startswith("MIT License") and "Copyright (c) 2026 Zachary Hatch" in text
