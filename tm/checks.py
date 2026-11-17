"""Load the model files and check them.

Every check returns a list of problems as plain sentences. An empty list is a
pass. Nothing here raises on bad model content: a broken model is a finding
of the validator, not a crash.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from tm import (
    CONTROL_OUTCOMES,
    ELEMENT_TYPES,
    KILL_CHAIN_IDS,
    OUTCOMES,
    RESOLUTIONS,
    SEVERITIES,
    STATUSES,
    STRIDE,
    STRIDE_BY_ELEMENT,
)

TECHNIQUE_ID = re.compile(r"^T\d{4}(\.\d{3})?$")
COMMIT_ID = re.compile(r"^[0-9a-f]{40}$")


class LoadError(Exception):
    """A file the validator needs is missing or is not what it should be."""


@dataclass
class Check:
    id: str
    name: str
    status: str = "pass"  # pass, fail or skip
    detail: str = ""
    problems: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {"id": self.id, "name": self.name, "status": self.status, "detail": self.detail, "problems": self.problems}


def make_check(check_id: str, name: str, problems: list[str], detail: str) -> Check:
    return Check(check_id, name, "fail" if problems else "pass", detail, problems)


# --- loading ---------------------------------------------------------------


def load_yaml(path: Path) -> object:
    try:
        return yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise LoadError(f"{path.name} not found at {path.parent.as_posix()}") from None
    except yaml.YAMLError as error:
        raise LoadError(f"{path.as_posix()} is not valid YAML: {error}") from None


def load_sources(path: Path) -> dict:
    """sources.yaml: which commit of each modelled repository the evidence points at."""
    data = load_yaml(path)
    repos = data.get("repos") if isinstance(data, dict) else None
    if not isinstance(repos, dict) or not repos:
        raise LoadError(f"{path.name} must have a 'repos' mapping")
    for name, entry in repos.items():
        if not isinstance(entry, dict) or not COMMIT_ID.match(str(entry.get("commit", ""))):
            raise LoadError(f"{path.name}: repo '{name}' needs a 40-character commit id")
    return repos


def load_attack(path: Path) -> dict:
    try:
        snapshot = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise LoadError(f"ATT&CK snapshot not found: {path.as_posix()}") from None
    for key in ("version", "source_url", "source_sha256", "techniques"):
        if key not in snapshot:
            raise LoadError(f"ATT&CK snapshot has no '{key}'")
    return snapshot


def load_models(models_dir: Path) -> list[dict]:
    """Every models/<id>/model.yaml, sorted by folder name."""
    if not models_dir.is_dir():
        raise LoadError(f"models directory not found: {models_dir.as_posix()}")
    models = []
    for path in sorted(models_dir.glob("*/model.yaml")):
        data = load_yaml(path)
        if not isinstance(data, dict):
            raise LoadError(f"{path.as_posix()} is not a mapping")
        data["_dir"] = path.parent
        data.setdefault("id", path.parent.name)
        models.append(data)
    if not models:
        raise LoadError(f"no model.yaml under {models_dir.as_posix()}")
    return models


# --- helpers ---------------------------------------------------------------


def _list(value: object) -> list:
    return value if isinstance(value, list) else []


def _text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _ids(items: list, where: str, problems: list[str]) -> dict:
    """Map id -> item, reporting missing and repeated ids."""
    found: dict = {}
    for index, item in enumerate(items, start=1):
        if not isinstance(item, dict) or not _text(item.get("id")):
            problems.append(f"{where} #{index}: no id")
            continue
        if item["id"] in found:
            problems.append(f"{where}: id '{item['id']}' is used twice")
        found[item["id"]] = item
    return found


def threat_targets(model: dict) -> dict[str, str]:
    """Id of every element and flow, mapped to its STRIDE element kind."""
    targets = {}
    for element in _list(model.get("elements")):
        if isinstance(element, dict) and _text(element.get("id")):
            targets[element["id"]] = element.get("type", "")
    for flow in _list(model.get("flows")):
        if isinstance(flow, dict) and _text(flow.get("id")):
            targets[flow["id"]] = "flow"
    return targets


def evidence_pointers(model: dict) -> list[tuple[str, dict]]:
    """Every evidence pointer in a model, with a label saying where it is."""
    pointers = []
    for threat in _list(model.get("threats")):
        if not isinstance(threat, dict):
            continue
        for mitigation in _list(threat.get("mitigations")):
            if isinstance(mitigation, dict):
                for pointer in _list(mitigation.get("evidence")):
                    pointers.append((f"threat {threat.get('id', '?')}", pointer))
    for finding in _list(model.get("findings")):
        if isinstance(finding, dict):
            for pointer in _list(finding.get("evidence")):
                pointers.append((f"finding {finding.get('id', '?')}", pointer))
            resolution = finding.get("resolution")
            if isinstance(resolution, dict):
                for pointer in _list(resolution.get("evidence")):
                    pointers.append((f"finding {finding.get('id', '?')} resolution", pointer))
    return pointers


def technique_uses(model: dict) -> dict[str, list[str]]:
    """Technique id -> where it is used (threat ids and kill chain ids)."""
    uses: dict[str, list[str]] = {}
    for threat in _list(model.get("threats")):
        if isinstance(threat, dict):
            for technique in _list(threat.get("attack")):
                uses.setdefault(str(technique), []).append(str(threat.get("id", "?")))
    for chain in _list(model.get("kill_chains")):
        if isinstance(chain, dict):
            for step in _list(chain.get("steps")):
                if isinstance(step, dict):
                    for technique in _list(step.get("attack")):
                        uses.setdefault(str(technique), []).append(str(chain.get("id", "?")))
    return uses


# --- checks ----------------------------------------------------------------


def check_structure(model: dict, repos: dict) -> list[str]:
    """Required parts exist, ids are unique, and every reference resolves."""
    name = model.get("id", "?")
    problems: list[str] = []

    def add(message: str) -> None:
        problems.append(f"{name}: {message}")

    for key in ("title", "summary"):
        if not _text(model.get(key)):
            add(f"'{key}' is required")
    if model.get("repo") not in repos:
        add(f"'repo' must be one of the repositories in sources.yaml, not '{model.get('repo')}'")
    for key in ("assets", "boundaries", "elements", "flows", "threats", "kill_chains"):
        if not _list(model.get(key)):
            add(f"'{key}' must be a non-empty list")

    local: list[str] = []
    boundaries = _ids(_list(model.get("boundaries")), "boundaries", local)
    elements = _ids(_list(model.get("elements")), "elements", local)
    flows = _ids(_list(model.get("flows")), "flows", local)
    _ids(_list(model.get("assets")), "assets", local)
    threats = _ids(_list(model.get("threats")), "threats", local)
    _ids(_list(model.get("kill_chains")), "kill_chains", local)
    _ids(_list(model.get("findings")), "findings", local)
    for message in local:
        add(message)
    for clash in sorted(set(elements) & set(flows)):
        add(f"id '{clash}' is both an element and a flow")

    for boundary_id, boundary in boundaries.items():
        for key in ("name", "trust"):
            if not _text(boundary.get(key)):
                add(f"boundary {boundary_id}: '{key}' is required")
    for asset in _list(model.get("assets")):
        if isinstance(asset, dict) and not (_text(asset.get("name")) and _text(asset.get("why"))):
            add(f"asset {asset.get('id', '?')}: 'name' and 'why' are required")
    for element_id, element in elements.items():
        if element.get("type") not in ELEMENT_TYPES:
            add(f"element {element_id}: type must be one of {', '.join(ELEMENT_TYPES)}")
        if element.get("boundary") not in boundaries:
            add(f"element {element_id}: boundary '{element.get('boundary')}' is not defined")
        if not _text(element.get("name")):
            add(f"element {element_id}: no name")
    for flow_id, flow in flows.items():
        for end in ("from", "to"):
            if flow.get(end) not in elements:
                add(f"flow {flow_id}: '{end}' is '{flow.get(end)}', which is not an element")
        if not _text(flow.get("label")):
            add(f"flow {flow_id}: no label")

    targets = threat_targets(model)
    for threat_id, threat in threats.items():
        if threat.get("element") not in targets:
            add(f"threat {threat_id}: element '{threat.get('element')}' is not an element or flow of this model")
        for key in ("title", "rationale"):
            if not _text(threat.get(key)):
                add(f"threat {threat_id}: '{key}' is required")
        for key in ("likelihood", "impact"):
            if threat.get(key) not in (1, 2, 3):
                add(f"threat {threat_id}: '{key}' must be 1, 2 or 3")
    return problems


def check_status(model: dict, repos: dict) -> list[str]:
    """Every threat has a status, and the status matches what the row claims.

    A mitigation is a claim, so it needs an evidence pointer. A threat with
    nothing to point at must say so by being a gap or an accepted risk.
    """
    name = model.get("id", "?")
    problems: list[str] = []
    findings = {f.get("id"): f for f in _list(model.get("findings")) if isinstance(f, dict)}
    finding_ids = set(findings)
    for threat in _list(model.get("threats")):
        if not isinstance(threat, dict):
            continue
        where = f"{name}: threat {threat.get('id', '?')}"
        status = threat.get("status")
        if status is None or _text(status) == "":
            problems.append(f"{where}: no status. Use one of {', '.join(STATUSES)}")
            continue
        if status not in STATUSES:
            problems.append(f"{where}: status '{status}' is not one of {', '.join(STATUSES)}")
            continue
        mitigations = _list(threat.get("mitigations"))
        for index, mitigation in enumerate(mitigations, start=1):
            if not isinstance(mitigation, dict) or not _text(mitigation.get("control")):
                problems.append(f"{where}: mitigation #{index} has no 'control' text")
                continue
            evidence = _list(mitigation.get("evidence"))
            if not evidence:
                problems.append(
                    f"{where}: mitigation #{index} has no evidence pointer. Link it to a file or mark the threat as a gap"
                )
            for pointer in evidence:
                problems.extend(f"{where}: {message}" for message in pointer_shape_problems(pointer, repos))
        if status in ("mitigated", "partial") and not mitigations:
            problems.append(f"{where}: status is '{status}' but no mitigation is listed")
        if status == "partial" and not _text(threat.get("residual")):
            problems.append(f"{where}: status is 'partial' but 'residual' does not say what remains")
        if status == "gap":
            if mitigations:
                problems.append(f"{where}: status is 'gap' but mitigations are listed. Use 'partial' if a control exists")
            if not _text(threat.get("gap")):
                problems.append(f"{where}: status is 'gap' but 'gap' does not say what is missing")
            if threat.get("finding") not in finding_ids:
                problems.append(f"{where}: a gap must name the finding that proposes a change ('finding')")
            else:
                resolution = findings[threat["finding"]].get("resolution")
                if isinstance(resolution, dict) and resolution.get("status") == "resolved":
                    problems.append(
                        f"{where}: status is 'gap' but its finding {threat['finding']} is resolved. Add the control as a mitigation"
                    )
        if status == "accepted" and not _text(threat.get("accepted_because")):
            problems.append(f"{where}: status is 'accepted' but 'accepted_because' gives no reason")
        if threat.get("finding") is not None and threat.get("finding") not in finding_ids:
            problems.append(f"{where}: finding '{threat.get('finding')}' is not defined in this model")
    return problems


def pointer_shape_problems(pointer: object, repos: dict) -> list[str]:
    if not isinstance(pointer, dict):
        return ["an evidence pointer must be a mapping with 'repo' and 'path'"]
    problems = []
    if pointer.get("repo") not in repos:
        problems.append(f"evidence repo '{pointer.get('repo')}' is not in sources.yaml")
    path = _text(pointer.get("path"))
    if not path or path.startswith("/") or "\\" in path or ".." in path.split("/"):
        problems.append(f"evidence path '{pointer.get('path')}' must be a relative path with forward slashes")
    if "contains" in pointer and not _text(pointer.get("contains")):
        problems.append(f"evidence '{path}': 'contains' is present but empty")
    unknown = sorted(set(pointer) - {"repo", "path", "contains", "label"})
    if unknown:
        problems.append(f"evidence '{path}': unknown key(s) {', '.join(unknown)}")
    return problems


def check_stride(model: dict) -> list[str]:
    """The STRIDE category is real and applies to the kind of element it is put on."""
    name = model.get("id", "?")
    problems = []
    targets = threat_targets(model)
    for threat in _list(model.get("threats")):
        if not isinstance(threat, dict):
            continue
        where = f"{name}: threat {threat.get('id', '?')}"
        category = threat.get("stride")
        if category not in STRIDE:
            problems.append(f"{where}: stride '{category}' is not one of {', '.join(STRIDE)}")
            continue
        kind = targets.get(threat.get("element"), "")
        allowed = STRIDE_BY_ELEMENT.get(kind)
        if allowed is not None and category not in allowed:
            problems.append(
                f"{where}: {STRIDE[category]} does not apply to a {kind} in STRIDE per element (allowed: {', '.join(allowed)})"
            )
    return problems


def check_attack(model: dict, snapshot: dict) -> list[str]:
    """Every technique id is in the pinned snapshot, current, correctly named and explained."""
    name = model.get("id", "?")
    problems = []
    techniques = snapshot["techniques"]
    described = model.get("attack") if isinstance(model.get("attack"), dict) else {}
    uses = technique_uses(model)
    for technique in sorted(set(uses) | set(described)):
        where = f"{name}: technique {technique}"
        if not TECHNIQUE_ID.match(technique):
            problems.append(f"{where}: not a technique id (expected T1234 or T1234.001)")
            continue
        known = techniques.get(technique)
        if known is None:
            problems.append(f"{where}: not in the ATT&CK {snapshot['version']} snapshot")
            continue
        if known["retired"]:
            problems.append(f"{where}: revoked or deprecated in ATT&CK {snapshot['version']}")
        entry = described.get(technique)
        if technique in uses and not isinstance(entry, dict):
            problems.append(f"{where}: used by {', '.join(uses[technique])} but not described under 'attack'")
            continue
        if technique not in uses:
            problems.append(f"{where}: described under 'attack' but no threat or kill chain step uses it")
        if isinstance(entry, dict):
            if entry.get("name") != known["name"]:
                problems.append(f"{where}: name is '{entry.get('name')}', the snapshot says '{known['name']}'")
            if not _text(entry.get("why")):
                problems.append(f"{where}: 'why' must say how the technique applies to this system")
    return problems


def check_kill_chains(model: dict) -> list[str]:
    """Seven stages in order, and a control can only break the chain if a threat row backs it."""
    name = model.get("id", "?")
    problems = []
    threats = {t.get("id"): t for t in _list(model.get("threats")) if isinstance(t, dict)}
    for chain in _list(model.get("kill_chains")):
        if not isinstance(chain, dict):
            continue
        where = f"{name}: kill chain {chain.get('id', '?')}"
        for key in ("title", "summary"):
            if not _text(chain.get(key)):
                problems.append(f"{where}: '{key}' is required")
        steps = [step for step in _list(chain.get("steps")) if isinstance(step, dict)]
        stages = [step.get("stage") for step in steps]
        if stages != list(KILL_CHAIN_IDS):
            problems.append(f"{where}: steps must be the seven kill chain stages in order ({', '.join(KILL_CHAIN_IDS)})")
            continue
        broken = False
        for step in steps:
            at = f"{where}, {step['stage']}"
            outcome = step.get("outcome")
            if outcome not in OUTCOMES:
                problems.append(f"{at}: outcome '{outcome}' is not one of {', '.join(OUTCOMES)}")
                continue
            if not _text(step.get("action")):
                problems.append(f"{at}: 'action' is required")
            if outcome in CONTROL_OUTCOMES:
                threat = threats.get(step.get("threat"))
                if threat is None:
                    problems.append(f"{at}: outcome '{outcome}' must name the threat whose control acts here ('threat')")
                elif not _list(threat.get("mitigations")) or (outcome == "stopped" and threat.get("status") not in ("mitigated", "partial")):
                    problems.append(
                        f"{at}: outcome '{outcome}' points at {step.get('threat')}, whose status is '{threat.get('status')}' "
                        f"with {len(_list(threat.get('mitigations')))} mitigation(s). A gap cannot stop anything"
                    )
                if not _text(step.get("control")):
                    problems.append(f"{at}: outcome '{outcome}' needs 'control' text")
            else:
                if _text(step.get("control")):
                    problems.append(f"{at}: outcome '{outcome}' cannot have a control")
                if step.get("threat") is not None and step.get("threat") not in threats:
                    problems.append(f"{at}: threat '{step.get('threat')}' is not defined")
            if broken and outcome not in ("not-reached", "not-applicable"):
                problems.append(f"{at}: the chain was stopped earlier, so this step must be 'not-reached'")
            if outcome == "not-reached" and not broken:
                problems.append(f"{at}: 'not-reached' is only valid after a 'stopped' step")
            if outcome == "stopped":
                broken = True
    return problems


def check_findings(models: list[dict], repos: dict) -> list[str]:
    """Findings are complete, ranked without ties, and tied to threats that exist."""
    problems = []
    ranks: dict[int, str] = {}
    seen: dict[str, str] = {}
    for model in models:
        name = model.get("id", "?")
        threats = {t.get("id"): t for t in _list(model.get("threats")) if isinstance(t, dict)}
        for finding in _list(model.get("findings")):
            if not isinstance(finding, dict):
                continue
            finding_id = finding.get("id", "?")
            where = f"{name}: finding {finding_id}"
            if finding_id in seen:
                problems.append(f"{where}: id is also used in {seen[finding_id]}")
            seen[finding_id] = name
            if finding.get("severity") not in SEVERITIES:
                problems.append(f"{where}: severity must be one of {', '.join(SEVERITIES)}")
            for key in ("title", "reasoning", "suggested_change", "known"):
                if not _text(finding.get(key)):
                    problems.append(f"{where}: '{key}' is required")
            resolution = finding.get("resolution")
            if not isinstance(resolution, dict) or resolution.get("status") not in RESOLUTIONS:
                problems.append(f"{where}: 'resolution' must have a status, one of {', '.join(RESOLUTIONS)}")
            else:
                if not _text(resolution.get("note")):
                    problems.append(f"{where}: 'resolution' needs a 'note' saying what the pinned commit shows")
                if resolution["status"] != "open" and not _list(resolution.get("evidence")):
                    problems.append(f"{where}: a {resolution['status']} finding needs 'evidence' at the pinned commit")
                for pointer in _list(resolution.get("evidence")):
                    problems.extend(f"{where}: resolution {message}" for message in pointer_shape_problems(pointer, repos))
                unknown = sorted(set(resolution) - {"status", "note", "evidence"})
                if unknown:
                    problems.append(f"{where}: unknown key(s) in 'resolution': {', '.join(unknown)}")
            if not _list(finding.get("repos")) or any(repo not in repos for repo in _list(finding.get("repos"))):
                problems.append(f"{where}: 'repos' must list repositories from sources.yaml")
            rank = finding.get("rank")
            if not isinstance(rank, int) or isinstance(rank, bool):
                problems.append(f"{where}: 'rank' must be a whole number (1 is the most serious)")
            elif rank in ranks:
                problems.append(f"{where}: rank {rank} is already used by {ranks[rank]}")
            else:
                ranks[rank] = finding_id
            linked = _list(finding.get("threats"))
            if not linked:
                problems.append(f"{where}: 'threats' must list at least one threat id")
            for threat_id in linked:
                if threat_id not in threats:
                    problems.append(f"{where}: threat '{threat_id}' is not defined in this model")
            if not _list(finding.get("evidence")):
                problems.append(f"{where}: 'evidence' must point at where the gap can be seen")
            for pointer in _list(finding.get("evidence")):
                problems.extend(f"{where}: {message}" for message in pointer_shape_problems(pointer, repos))
    ordered = sorted(ranks)
    if ordered and ordered != list(range(1, len(ordered) + 1)):
        problems.append(f"finding ranks must run 1 to {len(ordered)} with no holes, got {ordered}")
    by_rank = sorted(
        (f for m in models for f in _list(m.get("findings")) if isinstance(f, dict) and isinstance(f.get("rank"), int)),
        key=lambda f: f["rank"],
    )
    order = [SEVERITIES.index(f["severity"]) for f in by_rank if f.get("severity") in SEVERITIES]
    if order != sorted(order):
        problems.append("finding ranks do not follow severity: every high must rank above every medium, and medium above low")
    return problems
