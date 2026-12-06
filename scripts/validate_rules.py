"""Check every rule in rules/ against this repo's quality standard.

Run: python scripts/validate_rules.py
Exits with status 1 and lists every problem if any rule fails.
"""

from __future__ import annotations

import re
import sys
import uuid
from datetime import date
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = ROOT / "rules"
FIXTURES_DIR = ROOT / "tests" / "fixtures"

REQUIRED_FIELDS = [
    "title", "id", "status", "description", "references", "author", "date",
    "tags", "logsource", "detection", "falsepositives", "level",
]
STATUSES = {"stable", "test", "experimental", "deprecated", "unsupported"}
LEVELS = {"informational", "low", "medium", "high", "critical"}
TACTICS = {
    "reconnaissance", "resource-development", "initial-access", "execution",
    "persistence", "privilege-escalation", "defense-evasion", "credential-access",
    "discovery", "lateral-movement", "collection", "command-and-control",
    "exfiltration", "impact",
}
TECHNIQUE_TAG = re.compile(r"^attack\.t\d{4}(\.\d{3})?$")
FILENAME = re.compile(r"^[a-z0-9_]+\.yml$")


def rule_files() -> list[Path]:
    return sorted(RULES_DIR.rglob("*.yml"))


def check_rule(path: Path) -> list[str]:
    problems: list[str] = []
    try:
        rule = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        return [f"invalid YAML: {exc}"]
    if not isinstance(rule, dict):
        return ["file does not contain a YAML mapping"]

    for field in REQUIRED_FIELDS:
        if field not in rule or rule[field] in (None, "", []):
            problems.append(f"missing required field '{field}'")

    if not FILENAME.match(path.name):
        problems.append("file name must be lowercase snake_case ending in .yml")

    title = rule.get("title", "")
    if len(title) > 110:
        problems.append("title is longer than 110 characters")

    rule_id = str(rule.get("id", ""))
    try:
        if uuid.UUID(rule_id).version != 4:
            problems.append("id must be a version 4 UUID")
    except ValueError:
        problems.append(f"id '{rule_id}' is not a valid UUID")

    if rule.get("status") not in STATUSES:
        problems.append(f"status must be one of {sorted(STATUSES)}")
    if rule.get("level") not in LEVELS:
        problems.append(f"level must be one of {sorted(LEVELS)}")

    rule_date = rule.get("date")
    if not isinstance(rule_date, date):
        try:
            date.fromisoformat(str(rule_date))
        except ValueError:
            problems.append("date must be in YYYY-MM-DD format")

    tags = rule.get("tags") or []
    techniques = [t for t in tags if TECHNIQUE_TAG.match(t)]
    tactics = [t.split(".", 1)[1] for t in tags if t.startswith("attack.") and not TECHNIQUE_TAG.match(t)]
    if not techniques:
        problems.append("needs at least one ATT&CK technique tag, e.g. attack.t1059.001")
    if not tactics:
        problems.append("needs at least one ATT&CK tactic tag, e.g. attack.execution")
    for tactic in tactics:
        if tactic not in TACTICS:
            problems.append(f"unknown ATT&CK tactic tag 'attack.{tactic}'")
    for tag in tags:
        if tag != tag.lower():
            problems.append(f"tag '{tag}' must be lowercase")

    detection = rule.get("detection") or {}
    if "condition" not in detection:
        problems.append("detection has no condition")

    if not (FIXTURES_DIR / path.name).exists():
        problems.append(f"no test fixture at tests/fixtures/{path.name}")

    return problems


def main() -> int:
    files = rule_files()
    if not files:
        print("No rules found.")
        return 1

    failed = 0
    seen_ids: dict[str, Path] = {}
    for path in files:
        problems = check_rule(path)
        rule = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        rule_id = str(rule.get("id", ""))
        if rule_id in seen_ids:
            problems.append(f"duplicate id, also used by {seen_ids[rule_id].relative_to(ROOT)}")
        seen_ids[rule_id] = path

        rel = path.relative_to(ROOT)
        if problems:
            failed += 1
            print(f"FAIL  {rel}")
            for p in problems:
                print(f"      - {p}")
        else:
            print(f"ok    {rel}")

    print(f"\n{len(files) - failed}/{len(files)} rules passed validation.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
