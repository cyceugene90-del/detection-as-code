"""Convert every rule to a Splunk SPL query with pySigma.

Run: python scripts/convert.py
Output: build/splunk/<rule-file-name>.spl and build/splunk/savedsearches.conf

Windows rules use the Sysmon field mapping, so they expect Sysmon process-creation
events (EventCode=1). Adjust the pipeline in build_backend() to match your own data.
"""

from __future__ import annotations

import sys
from pathlib import Path

import yaml
from sigma.backends.splunk import SplunkBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.sysmon import sysmon_pipeline
from sigma.pipelines.splunk import splunk_windows_pipeline

ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = ROOT / "rules"
OUT_DIR = ROOT / "build" / "splunk"
# Splunk alert.severity: 2=info, 3=low, 4=medium, 5=high, 6=critical
SPLUNK_SEVERITY = {"informational": 2, "low": 3, "medium": 4, "high": 5, "critical": 6}


def build_backend(product: str) -> SplunkBackend:
    if product == "windows":
        return SplunkBackend(sysmon_pipeline() + splunk_windows_pipeline())
    return SplunkBackend()


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    failures = 0
    stanzas: list[str] = []

    for path in sorted(RULES_DIR.rglob("*.yml")):
        rel = path.relative_to(ROOT)
        try:
            text = path.read_text(encoding="utf-8")
            raw = yaml.safe_load(text)
            collection = SigmaCollection.from_yaml(text)
            rule = collection.rules[0]
            product = rule.logsource.product or ""
            queries = build_backend(product).convert(collection)
        except Exception as exc:  # pySigma raises many exception types
            failures += 1
            print(f"FAIL  {rel}: {exc}")
            continue

        query = "\n".join(queries)
        (OUT_DIR / f"{path.stem}.spl").write_text(query + "\n", encoding="utf-8")
        stanzas.append(
            f"[{rule.title}]\n"
            f"search = {' '.join(query.split())}\n"
            f"description = {' '.join(raw['description'].split())}\n"
            f"dispatch.earliest_time = -15m\n"
            f"dispatch.latest_time = now\n"
            f"alert.severity = {SPLUNK_SEVERITY.get(rule.level.name.lower() if rule.level else 'medium', 4)}\n"
        )
        print(f"ok    {rel}")

    (OUT_DIR / "savedsearches.conf").write_text("\n".join(stanzas), encoding="utf-8")
    print(f"\nConverted {len(stanzas)} rules to {OUT_DIR.relative_to(ROOT)}/")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
