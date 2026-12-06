# detection-as-code

![detection-ci](https://github.com/cyceugene90-del/detection-as-code/actions/workflows/ci.yml/badge.svg)
![rules](https://img.shields.io/badge/sigma_rules-10-blue)
![ATT&CK techniques](https://img.shields.io/badge/ATT%26CK_techniques-14-red)
![license](https://img.shields.io/badge/license-MIT-green)

A library of **Sigma detection rules** managed like software. Every rule is
version-controlled, mapped to **MITRE ATT&CK**, tested against sample malicious and
benign events, and converted to **Splunk SPL** automatically by a CI pipeline.

> Detections that aren't tested drift, break silently, and drown analysts in false
> positives. This repo treats them like code: reviewed, tested, and shipped through a pipeline.

---

## How it works

```
 rules/*.yml ──► validate ──► test against ──► check ATT&CK ──► convert to ──► Splunk
 (Sigma)         metadata     sample events     coverage docs    Splunk SPL      artifact
                 ▲                                                                │
                 └──────────────── fails the build if anything breaks ◄───────────┘
```

On every push and pull request, [GitHub Actions](.github/workflows/ci.yml):

1. **Validates** each rule: required fields, a unique UUID, a valid level and status,
   ATT&CK tactic and technique tags, and a matching test file.
2. **Tests** each rule: it must fire on every event under `match` and stay silent on
   every benign look-alike under `nomatch`. pySigma must also parse it cleanly.
3. **Checks** that the ATT&CK coverage report is up to date.
4. **Converts** every rule to Splunk SPL plus a ready-to-import `savedsearches.conf`,
   published as a build artifact.

## Detections

| Rule | ATT&CK | Level |
|---|---|---|
| [PowerShell launched with an encoded command](rules/windows/process_creation/proc_creation_win_powershell_encoded_command.yml) | T1059.001, T1027 | medium |
| [Certutil used to download a file](rules/windows/process_creation/proc_creation_win_certutil_download.yml) | T1105, T1218 | high |
| [LSASS memory dump through comsvcs.dll](rules/windows/process_creation/proc_creation_win_lsass_dump_comsvcs.yml) | T1003.001, T1218.011 | critical |
| [Volume Shadow Copies deleted](rules/windows/process_creation/proc_creation_win_shadow_copy_deletion.yml) | T1490 | high |
| [Windows event log cleared with wevtutil](rules/windows/process_creation/proc_creation_win_wevtutil_clear_log.yml) | T1070.001 | high |
| [User added to local Administrators](rules/windows/process_creation/proc_creation_win_net_add_local_admin.yml) | T1098 | medium |
| [Office application spawns a shell](rules/windows/process_creation/proc_creation_win_office_spawns_shell.yml) | T1566.001, T1204.002 | high |
| [Scheduled task runs from a user-writable folder](rules/windows/process_creation/proc_creation_win_schtasks_suspicious_path.yml) | T1053.005 | medium |
| [Reverse shell through /dev/tcp](rules/linux/process_creation/proc_creation_lnx_reverse_shell_dev_tcp.yml) | T1059.004, T1095 | high |
| [Download piped straight into a shell](rules/linux/process_creation/proc_creation_lnx_download_piped_to_shell.yml) | T1105, T1059.004 | medium |

Full mapping: [docs/coverage.md](docs/coverage.md). To see it as a heat map, load
[docs/attack-navigator-layer.json](docs/attack-navigator-layer.json) into
[MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)
(*Open Existing Layer → Upload from local*).

## Repository layout

```
rules/                      Sigma rules, grouped by platform and log source
tests/fixtures/             sample events per rule: `match` and `nomatch`
tests/test_rules.py         runs every rule against its fixtures
tests/test_sigma_eval.py    unit tests for the evaluator itself
scripts/sigma_eval.py       lightweight Sigma evaluator used by the tests
scripts/validate_rules.py   metadata and quality checks
scripts/coverage.py         builds the ATT&CK coverage report and Navigator layer
scripts/convert.py          converts rules to Splunk SPL with pySigma
docs/                       generated coverage report
.github/workflows/ci.yml    the pipeline
```

## Run it locally

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python scripts/validate_rules.py   # metadata checks
python -m pytest -v                # detection tests
python scripts/coverage.py         # regenerate docs/coverage.md
python scripts/convert.py          # write Splunk queries to build/splunk/
```

## Adding a rule

1. Create `rules/<platform>/<category>/<name>.yml` in Sigma format. Generate an ID with
   `python -c "import uuid; print(uuid.uuid4())"`.
2. Create `tests/fixtures/<same-name>.yml` with at least one `match` event and one
   realistic benign `nomatch` event. The benign case is what keeps false positives down.
3. Run `python scripts/coverage.py`, then open a pull request. CI does the rest.

## Design notes

- **Why a custom evaluator?** pySigma converts rules to queries but doesn't execute
  them. `sigma_eval.py` implements the parts of the Sigma spec used here (modifiers,
  wildcards, `1 of` / `all of` conditions, case-insensitive matching), so rules can be
  unit-tested in milliseconds without a SIEM. It has its own tests, so a bug in the
  harness can't hide a broken rule.
- **Field mapping.** Windows rules use the Sysmon pipeline, so the generated SPL
  expects Sysmon EventCode 1 data. To target Windows Security event 4688 or an EDR
  instead, change the pipeline in `scripts/convert.py`.
- **Tuning.** Every rule documents its known false positives. Treat `experimental`
  rules as hunting leads until you've baselined them in your own environment.

## Roadmap

- [ ] Rules for network, DNS and cloud (AWS CloudTrail) log sources
- [ ] Elastic and Microsoft Sentinel (KQL) conversion targets
- [ ] Replay tests against Atomic Red Team telemetry
- [ ] Automatic deployment of saved searches to a lab Splunk instance

## Disclaimer

All IP addresses in the tests come from documentation ranges (RFC 5737). Test these
rules in your own environment before relying on them in production.

## License

[MIT](LICENSE) © Eugene Chiang
