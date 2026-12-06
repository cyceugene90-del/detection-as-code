"""Every rule must fire on its 'match' events and stay quiet on its 'nomatch' events.

Fixtures live in tests/fixtures/<rule-file-name>.yml:

    match:      # events the rule MUST detect
      - {Image: ..., CommandLine: ...}
    nomatch:    # benign look-alikes the rule must NOT detect
      - {Image: ..., CommandLine: ...}
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
import yaml
from sigma.collection import SigmaCollection

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from sigma_eval import load_rule, matches  # noqa: E402

RULE_FILES = sorted((ROOT / "rules").rglob("*.yml"))
FIXTURES = ROOT / "tests" / "fixtures"


def _fixture(rule_path: Path) -> dict:
    path = FIXTURES / rule_path.name
    assert path.exists(), f"missing fixture {path.relative_to(ROOT)}"
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _cases(kind: str):
    for rule_path in RULE_FILES:
        fixture_path = FIXTURES / rule_path.name
        if not fixture_path.exists():
            continue
        events = yaml.safe_load(fixture_path.read_text(encoding="utf-8")).get(kind) or []
        for i, event in enumerate(events):
            yield pytest.param(rule_path, event, id=f"{rule_path.stem}-{kind}{i}")


@pytest.mark.parametrize("rule_path", RULE_FILES, ids=lambda p: p.stem)
def test_rule_is_valid_sigma(rule_path: Path):
    """pySigma must parse the rule without errors."""
    collection = SigmaCollection.from_yaml(rule_path.read_text(encoding="utf-8"))
    assert not collection.errors, collection.errors
    assert len(collection.rules) == 1


@pytest.mark.parametrize("rule_path", RULE_FILES, ids=lambda p: p.stem)
def test_rule_has_both_kinds_of_fixture(rule_path: Path):
    fixture = _fixture(rule_path)
    assert fixture.get("match"), "add at least one event the rule should detect"
    assert fixture.get("nomatch"), "add at least one benign event the rule should ignore"


@pytest.mark.parametrize("rule_path,event", list(_cases("match")))
def test_rule_detects_malicious_event(rule_path: Path, event: dict):
    assert matches(load_rule(rule_path), event), f"rule did not fire on: {event}"


@pytest.mark.parametrize("rule_path,event", list(_cases("nomatch")))
def test_rule_ignores_benign_event(rule_path: Path, event: dict):
    assert not matches(load_rule(rule_path), event), f"false positive on: {event}"
