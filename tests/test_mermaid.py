"""Mermaid: the diagrams this repository generates, and the two checks on them."""

from __future__ import annotations

from conftest import FIXTURES, ROOT

from tm import mermaid

GOOD = """flowchart LR
  subgraph Z1["Zone one"]
    A["Client"]
  end
  B[("Store")]
  A -->|"F1 request"| B
  classDef hot fill:#f8d7da,stroke:#842029,color:#000;
  class A hot;"""


def markdown_files() -> list:
    return [ROOT / "README.md", ROOT / "FINDINGS.md", *sorted((ROOT / "models").glob("*/README.md"))]


def all_diagrams() -> list[dict]:
    diagrams = []
    for path in markdown_files():
        for line, text in mermaid.extract_blocks(path.read_text(encoding="utf-8")):
            diagrams.append({"name": f"{path.relative_to(ROOT).as_posix()}:{line}", "text": text})
    return diagrams


def test_every_model_page_has_a_data_flow_diagram_and_its_kill_chains(real_models):
    for model in real_models:
        blocks = mermaid.extract_blocks((ROOT / "models" / model["id"] / "README.md").read_text(encoding="utf-8"))
        assert len(blocks) == 1 + len(model["kill_chains"])
        assert blocks[0][1].startswith("flowchart LR")


def test_readme_shows_each_models_headline_diagram(real_models):
    blocks = [text for _, text in mermaid.extract_blocks((ROOT / "README.md").read_text(encoding="utf-8"))]
    for model in real_models:
        assert mermaid.dfd(model) in blocks


def test_the_data_flow_diagram_has_every_element_flow_and_zone(real_models):
    for model in real_models:
        text = mermaid.dfd(model)
        for boundary in model["boundaries"]:
            assert f"subgraph {boundary['id']}[" in text
        for element in model["elements"]:
            assert f"    {element['id']}" in text
        assert text.count("-->|") == len(model["flows"])
        assert text.count("\n  end") == len(model["boundaries"])


def test_committed_diagrams_pass_the_structural_check():
    diagrams = all_diagrams()
    assert len(diagrams) >= 10
    for diagram in diagrams:
        assert mermaid.lint(diagram["text"]) == [], diagram["name"]


def test_structural_check_accepts_a_good_diagram():
    assert mermaid.lint(GOOD) == []


def test_structural_check_rejects_broken_diagrams():
    cases = {
        "the committed bad fixture": (FIXTURES / "bad-diagram.mmd").read_text(encoding="utf-8"),
        "unclosed subgraph": GOOD.replace("  end\n", ""),
        "edge to an undeclared node": GOOD.replace("| B", "| C"),
        "unbalanced quote": GOOD.replace('A["Client"]', 'A["Client]'),
        "unbalanced bracket": GOOD.replace('B[("Store")]', 'B[("Store")'),
        "unknown diagram type": GOOD.replace("flowchart LR", "flowchrt LR"),
        "end without subgraph": GOOD + "\n  end",
        "empty": "",
        "free text": GOOD + "\n  this is not mermaid",
    }
    for name, text in cases.items():
        assert mermaid.lint(text), f"{name} was accepted"


def test_unclosed_code_fence_is_reported():
    blocks = mermaid.extract_blocks("text\n```mermaid\nflowchart LR\n  A[\"a\"]\n")
    assert len(blocks) == 1 and "the code fence is never closed" in mermaid.lint(blocks[0][1])


def test_labels_cannot_break_out_of_their_quotes():
    text = mermaid.label('say "hi" <b> {x} | a#b `c`')
    for char in '"<>{}|#`':
        assert char not in text.replace("<br/>", "")
    assert mermaid.label("") == " "
    assert "<br/>" in mermaid.label("word " * 20, width=20)


def test_mermaid_itself_parses_every_committed_diagram(mermaid_parser):
    diagrams = all_diagrams()
    outcome = mermaid.parse_with_mermaid(diagrams)
    assert "error" not in outcome, outcome
    assert len(outcome["results"]) == len(diagrams)
    assert [item for item in outcome["results"] if not item["ok"]] == []
    assert outcome["mermaid"].split(".")[0].isdigit()


def test_mermaid_itself_rejects_the_broken_fixture(mermaid_parser):
    """Negative control for the parser: it must be able to say no."""
    text = (FIXTURES / "bad-diagram.mmd").read_text(encoding="utf-8")
    outcome = mermaid.parse_with_mermaid([{"name": "bad", "text": text}, {"name": "good", "text": GOOD}])
    results = {item["name"]: item for item in outcome["results"]}
    assert results["bad"]["ok"] is False and "Parse error" in results["bad"]["error"]
    assert results["good"]["ok"] is True
