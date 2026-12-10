# Writing a scenario

A scenario is one YAML file. It names the attack in plain words and lists the
actions the range applies to the site while the collector polls it.

```yaml
id: S7
title: Spoofed inverter inflating solar generation
description: >-
  The solar inverter itself reports 30% more generation than it produces.
polls: 120                 # how many collection cycles the run lasts
measure: tariff            # optional: tariff | continuity (see below)
actions:
  - {kind: device_scale, asset: pv-1, factor: 1.3, after_s: 60}
```

Times (`after_s`, `for_s`) are seconds of site time from the start of the run.
Device ids (`meter-grid`, `pv-1`, `bmc-a`, ...) are the ones in `site/site.yaml`.

## Actions

Actions act in four places, which decides which defences can see them.

| Kind | Where | Parameters | What it does |
|---|---|---|---|
| `scale` | network path | `device`, `factor`, `after_s` | Multiplies readings in transit. |
| `drop` | network path | `device`, `after_s`, `above_w` (optional) | Deletes readings, or only those above a power. |
| `replay` | network path | `device`, `after_s`, `for_s` | Sends an old reading again instead of the new ones. |
| `rogue` | network path | `device`, `factor`, `after_s` | A second collector with an unauthorised key sends false readings. |
| `outage` | network path | `device` (`"*"` for all), `after_s`, `for_s` | Cuts the link; the collector must buffer and resend. |
| `device_scale` | device | `asset`, `factor`, `after_s` | The device itself lies: power and energy counters are scaled at the source. |
| `clock_skew` | collector | `offset_s`, `after_s` | The collector's wall clock jumps; its monotonic clock does not. |
| `edit_report` | after publication | `device`, `factor` | The published report is edited. |
| `edit_bundle` | after publication | `device`, `factor` | The evidence bundle is edited. |

## Measures

By default a run is scored on the total energy reported against the truth.

- `measure: tariff` scores energy per tariff window, so moving consumption between
  windows counts as an error even if the total is right (S5).
- `measure: continuity` scores recovery after an outage and whether lost readings
  are declared in the report (S8).

## Running it

```sh
python -m seal_ot.runner path/to/my-scenario.yaml --config both --out results
python -m seal_ot.scoring.report_html results
```

To score it against NIS2, add its id and the Article 21(2) points it exercises to
`seal_ot/scoring/nis2_mapping.yaml`. A scenario added to the library also needs a
test in `tests/test_scenarios.py` showing what the hardened configuration detects.
