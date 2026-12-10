# Contributing to SEAL-OT

Contributions are welcome: new scenarios, device emulators, collectors, scoring
metrics, deployment targets and fixes.

## Getting started

```sh
python -m venv .venv
. .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
python -m pytest -q
```

## What a change needs

- **Tests.** Every behaviour change comes with a test. A new scenario needs a test
  that shows what the hardened configuration detects, and what it cannot.
- **Honest scoring.** Scores are measured against the site's ground truth. Do not
  tune a scenario or a weight to make a configuration look better.
- **Real protocols.** Emulators follow the published specification of the device
  (SunSpec, DMTF Redfish, SNMP MIBs, vendor APIs) and cite it.
- **No secrets.** Never commit keys, passwords or run outputs; `.gitignore` covers
  `*.key`, `results/` and `data/`.

See [docs/writing-scenarios.md](docs/writing-scenarios.md) for the scenario format.

## Submitting

Open a merge request with a short description of what changed and why. Keep one
change per merge request. By contributing you agree that your contribution is
licensed under the Apache License 2.0.
