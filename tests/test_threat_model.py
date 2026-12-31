import ast
from collections import Counter

from scripts.render_docs import ROOT, load_model, render

MODEL = load_model()
THREATS = MODEL["threats"]


def threats_with_checks() -> Counter:
    found = Counter()
    for path in (ROOT / "validation").glob("test_*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.FunctionDef):
                for mark in node.decorator_list:
                    if isinstance(mark, ast.Call) and getattr(mark.func, "id", "") == "threat":
                        found[mark.args[0].value] += 1
    return found


def test_ids_run_from_t01_to_t26():
    assert [t["id"] for t in THREATS] == [f"T{n:02}" for n in range(1, 27)]


def test_titles_are_distinct():
    assert len({t["title"] for t in THREATS}) == len(THREATS)


def test_every_stride_category_is_covered():
    assert {t["stride"] for t in THREATS} == {
        "Spoofing",
        "Tampering",
        "Repudiation",
        "Information disclosure",
        "Denial of service",
        "Elevation of privilege",
    }


def test_every_addressed_threat_has_one_live_check_and_open_ones_have_none():
    addressed = {t["id"]: 1 for t in THREATS if t["status"] == "addressed"}
    assert threats_with_checks() == addressed


def test_framework_items_are_defined_and_used():
    used_csf = {item for t in THREATS for item in t["csf"]}
    assert used_csf == set(MODEL["csf"])
    assert all(t["csf"] for t in THREATS)
    assert {item for t in THREATS for item in t["cis"]} <= set(MODEL["cis"])


def test_docs_are_up_to_date():
    for name, text in render().items():
        assert (ROOT / "docs" / name).read_text(encoding="utf-8") == text, f"{name} is out of date"
