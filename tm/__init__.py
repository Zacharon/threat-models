"""Threat models as data: load, validate, render.

The YAML under models/ is the source of truth. Everything a reader sees in
Markdown is generated from it, and `python demo.py` fails when the two differ.
"""

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

STRIDE = {
    "S": "Spoofing",
    "T": "Tampering",
    "R": "Repudiation",
    "I": "Information disclosure",
    "D": "Denial of service",
    "E": "Elevation of privilege",
}

# STRIDE per element: which categories apply to which kind of DFD element.
# This is the standard table from Microsoft's SDL threat modelling guidance.
# Repudiation on a data store applies when the store is itself a log, which
# is the only way it is used here.
STRIDE_BY_ELEMENT = {
    "external": "SR",
    "process": "STRIDE",
    "store": "TRID",
    "flow": "TID",
}

ELEMENT_TYPES = ("external", "process", "store")

STATUSES = ("mitigated", "partial", "gap", "accepted")
STATUS_LABELS = {
    "mitigated": "Mitigated",
    "partial": "Partly mitigated",
    "gap": "Gap",
    "accepted": "Accepted",
}

# Lockheed Martin Cyber Kill Chain, in order.
KILL_CHAIN = (
    ("reconnaissance", "Reconnaissance"),
    ("weaponization", "Weaponization"),
    ("delivery", "Delivery"),
    ("exploitation", "Exploitation"),
    ("installation", "Installation"),
    ("command-and-control", "Command and control"),
    ("actions-on-objectives", "Actions on objectives"),
)
KILL_CHAIN_IDS = tuple(stage for stage, _ in KILL_CHAIN)

# What happens to the attacker at a kill chain step.
OUTCOMES = {
    "proceeds": "No control acts here",
    "narrowed": "A control limits this step but does not stop it",
    "detected": "Not stopped, but noticed",
    "stopped": "A control breaks the chain here",
    "not-reached": "Not reached, because the chain broke earlier",
    "not-applicable": "This stage does not exist in this attack",
}
CONTROL_OUTCOMES = ("narrowed", "detected", "stopped")

SEVERITIES = ("high", "medium", "low")

# What the modelled repository shows about a finding at the pinned commit.
RESOLUTIONS = ("resolved", "partly-resolved", "open")
RESOLUTION_LABELS = {"resolved": "Resolved", "partly-resolved": "Partly resolved", "open": "Open"}


def risk(likelihood: int, impact: int) -> tuple[int, str]:
    """Score and band for a 1-3 likelihood and a 1-3 impact."""
    score = likelihood * impact
    band = "High" if score >= 6 else "Medium" if score >= 3 else "Low"
    return score, band
