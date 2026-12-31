"""Runs the checks against one stack and saves what AWS answered.

uv run pytest validation --stack baseline
uv run pytest validation --stack hardened
"""

import json
from datetime import UTC, datetime

import pytest

from validation.lab import ROOT, Lab, redact

RESULTS: dict[str, list[dict]] = {}


def pytest_addoption(parser):
    parser.addoption("--stack", choices=["baseline", "hardened"], required=True)


@pytest.fixture(scope="session")
def lab(request) -> Lab:
    lab = Lab(request.config.getoption("--stack"))
    lab.wait_until_ready()
    return lab


@pytest.fixture
def observe(request):
    """Keep a line of evidence for the report."""
    request.node.observations = []

    def add(action: str, answer) -> None:
        request.node.observations.append({"action": action, "answer": redact(str(answer))})

    return add


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    report = (yield).get_result()
    # Setup is recorded only when it goes wrong, so that a broken run is not reported as a pass.
    if report.when != "call" and not (report.when == "setup" and not report.passed):
        return
    marker = item.get_closest_marker("threat")
    RESULTS.setdefault(item.path.stem, []).append(
        {
            "threat": marker.args[0] if marker else None,
            "check": item.name,
            "outcome": report.outcome,
            "observations": getattr(item, "observations", []),
        }
    )


def pytest_sessionfinish(session):
    options = session.config.option
    if options.keyword or options.markexpr or any("::" in arg for arg in session.config.args):
        return  # A partial run must not replace a full one.
    folder = ROOT / "results" / options.stack
    for module, checks in RESULTS.items():
        folder.mkdir(parents=True, exist_ok=True)
        content = {"finished": datetime.now(UTC).isoformat(timespec="seconds"), "checks": checks}
        (folder / f"{module}.json").write_text(json.dumps(content, indent=2) + "\n", encoding="utf-8")
