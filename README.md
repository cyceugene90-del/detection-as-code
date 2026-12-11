# detection-as-code

![detection-ci](https://github.com/cyceugene90-del/detection-as-code/actions/workflows/ci.yml/badge.svg)
![security](https://github.com/cyceugene90-del/detection-as-code/actions/workflows/security.yml/badge.svg)
![rules](https://img.shields.io/badge/sigma_rules-10-blue)
![ATT&CK techniques](https://img.shields.io/badge/ATT%26CK_techniques-14-red)
![license](https://img.shields.io/badge/license-MIT-green)

I wanted to see what happens if I treat detection rules like software. This is the result: a small library of Sigma rules where every rule is under version control, mapped to MITRE ATT&CK, tested against sample attack and benign events, and converted into Splunk queries automatically by a CI pipeline.

The reason for doing it this way is simple. In my experience, detections that are not tested tend to drift, break without anyone noticing, and bury analysts in false positives. Treating them like code means every change is reviewed, tested and shipped through the same pipeline.

## How it works

```
 rules/*.yml ──► validate ──► test against ──► check ATT&CK ──► convert to ──► Splunk
 (Sigma)         metadata     sample events     coverage docs    Splunk SPL      artifact
                 ▲                                                                │
                 └──────────────── fails the build if anything breaks ◄───────────┘
```

Every push and pull request runs the [CI pipeline](.github/workflows/ci.yml), which does four things.

1. It validates each rule. A rule must have the required fields, a unique UUID, a valid level and status, ATT&CK tactic and technique tags, and a matching test file.
2. It tests each rule. The rule must fire on every event listed under `match`, including known evasion variants, and stay silent on every benign look-alike listed under `nomatch`. pySigma must also be able to parse it cleanly.
3. It checks that the ATT&CK coverage report is up to date.
4. It converts every rule into Splunk SPL, along with a `savedsearches.conf` file that can be imported directly, and publishes them as a build artifact.

There is also a separate [security workflow](.github/workflows/security.yml) that runs Bandit, pip-audit, Semgrep (with code, workflow and secret rules) and actionlint on every change and once a week. All workflow actions are pinned to commit SHAs, and Dependabot keeps them and the Python dependencies up to date.

## The rules

| Rule | ATT&CK | Level |
|---|---|---|
| [PowerShell launched with an encoded command](rules/windows/process_creation/proc_creation_win_powershell_encoded_command.yml) | T1059.001, T1027 | medium |
| [Certutil used to download a file](rules/windows/process_creation/proc_creation_win_certutil_download.yml) | T1105, T1218 | high |
| [LSASS memory dump through comsvcs.dll](rules/windows/process_creation/proc_creation_win_lsass_dump_comsvcs.yml) | T1003.001, T1218.011 | critical |
| [Volume Shadow Copies deleted or shrunk](rules/windows/process_creation/proc_creation_win_shadow_copy_deletion.yml) | T1490 | high |
| [Windows event log cleared from the command line](rules/windows/process_creation/proc_creation_win_wevtutil_clear_log.yml) | T1070.001 | high |
| [User added to local Administrators](rules/windows/process_creation/proc_creation_win_net_add_local_admin.yml) | T1098 | medium |
| [Office application spawns a shell, script host or LOLBin](rules/windows/process_creation/proc_creation_win_office_spawns_shell.yml) | T1566.001, T1204.002 | high |
| [Scheduled task runs from a user-writable folder](rules/windows/process_creation/proc_creation_win_schtasks_suspicious_path.yml) | T1053.005 | medium |
| [Reverse shell through /dev/tcp](rules/linux/process_creation/proc_creation_lnx_reverse_shell_dev_tcp.yml) | T1059.004, T1095 | high |
| [Download executed straight into a shell or interpreter](rules/linux/process_creation/proc_creation_lnx_download_piped_to_shell.yml) | T1105, T1059.004 | medium |

The full mapping is in [docs/coverage.md](docs/coverage.md). To see it as a heat map, load [docs/attack-navigator-layer.json](docs/attack-navigator-layer.json) into [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) using *Open Existing Layer* and then *Upload from local*.

## Evasion testing

Catching the textbook version of an attack is the easy part, so I also test each rule against the common ways attackers get around simple detections. When I stress-tested the first version of these rules on 6 December 2026, 22 of 26 common variants got through. All 26 are now caught, and they are kept as regression tests so they stay caught.

| Evasion | Example | Fix |
|---|---|---|
| Abbreviated flags | `powershell -e`, `-enco`, `-EncodedCommand:` | a regex that covers every abbreviation PowerShell accepts |
| Dash substitution | `certutil` with an en dash or a slash in place of the hyphen, `schtasks -create` | the Sigma `windash` modifier |
| Obfuscated ordinals | `comsvcs.dll #+0000^24`, `#-4294967272` | an ordinal regex plus the 32-bit wraparound value |
| Alternative tooling | deleting `Win32_ShadowCopy` from PowerShell, `Clear-EventLog`, `vssadmin resize shadowstorage` | extra selections in the rules |
| Environment variables | `schtasks /tr %TEMP%\x.exe` | `%TEMP%`, `%APPDATA%` and similar paths |
| Localisation | `net localgroup Administradores` | stems that match localised group names |
| Newer phishing parents and LOLBin children | OneNote starting cmd, Word starting rundll32 | longer parent and child process lists |
| Shell tricks | `bash <(curl …)`, `sh -c "$(wget …)"`, `curl … \| python3` | process substitution, command substitution and interpreters |

Making a rule broader can easily create false positives, so every rule I widened also gained new benign look-alikes. Examples include `powershell -ep bypass -File`, `net localgroup administrators x /delete` and `x=$(curl …/health)`. The tests fail if any of those trigger an alert.

### Gaps I know about

- Renamed binaries for tools that have no `OriginalFileName` check, for example a copied `comsvcs.dll`.
- Commands that are built at runtime, such as string concatenation, `Invoke-Expression` on variables, or Base64 inside Base64. Process creation logs only show the outer command.
- Shadow copy deletion through the VSS COM API or direct driver calls, and log clearing through the Event Log API. These need API or ETW telemetry rather than command lines.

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
.github/workflows/          CI and security pipelines
```

## Running it locally

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python scripts/validate_rules.py   # metadata checks
python -m pytest -v                # detection tests
python scripts/coverage.py         # regenerate docs/coverage.md
python scripts/convert.py          # write Splunk queries to build/splunk/
```

## Adding a rule

1. Create `rules/<platform>/<category>/<name>.yml` in Sigma format. You can generate an ID with `python -c "print(__import__('uuid').uuid4())"`.
2. Create `tests/fixtures/<same-name>.yml` with at least one `match` event and one realistic benign `nomatch` event. The benign case is what keeps false positives down, so it is worth thinking about carefully.
3. Run `python scripts/coverage.py` and open a pull request. CI takes care of the rest.

## Design notes

- **Why I wrote my own evaluator.** pySigma converts rules into queries, but it does not run them. `sigma_eval.py` implements the parts of the Sigma specification that these rules use, including modifiers, wildcards, `1 of` and `all of` conditions, and case-insensitive matching. That lets me unit-test rules in milliseconds without needing a SIEM. The evaluator has its own tests as well, so a bug in the test harness cannot hide a broken rule.
- **Field mapping.** The Windows rules use the Sysmon pipeline, so the generated SPL expects Sysmon EventCode 1 data. To target Windows Security event 4688 or an EDR instead, change the pipeline in `scripts/convert.py`.
- **Tuning.** Every rule documents its known false positives. I would treat `experimental` rules as hunting leads until they have been baselined in your own environment.

## What I plan to add

- [ ] Rules for network, DNS and cloud (AWS CloudTrail) log sources
- [ ] Elastic and Microsoft Sentinel (KQL) conversion targets
- [ ] Replay tests against Atomic Red Team telemetry
- [ ] Automatic deployment of saved searches to a lab Splunk instance

## Disclaimer

All IP addresses in the tests come from documentation ranges (RFC 5737). Please test these rules in your own environment before relying on them in production.

## License

[MIT](LICENSE) © Eugene Chiang
