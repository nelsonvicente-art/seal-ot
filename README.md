# SEAL-OT

**Your energy meter can lie. Would you notice?**

[![Licence: Apache 2.0](https://img.shields.io/badge/licence-Apache%202.0-blue)](LICENSE)
[![Release](https://img.shields.io/github/v/release/nelsonvicente-art/seal-ot)](https://github.com/nelsonvicente-art/seal-ot/releases)
[![NIS2 Article 21(2)](https://img.shields.io/badge/mapped%20to-NIS2%20Art.%2021(2)-0a7)](docs/nis2-mapping.md)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-informational)](pyproject.toml)

English · [Português](README.pt.md)

SEAL-OT is an open-source cyber range for energy telemetry. It emulates a small
data centre with solar generation (grid meter, solar inverter, server BMC, rack
PDU) speaking their real protocols, attacks its data in eleven ways, and
measures, against known ground truth, what each defence detects, contains,
recovers and lets through. Results map to the measures of NIS2 Article 21(2).

```sh
git clone https://github.com/nelsonvicente-art/seal-ot && cd seal-ot
sh deploy/compose/run-scenarios.sh        # Docker; results and an HTML readiness report in ./results
```

## What it shows

<img src="docs/assets/results.png" width="600" alt="Score per attack: conventional telemetry against signed and cross-checked telemetry">

Five independent runs on clean machines ([docs/results.md](docs/results.md)):

- **Conventional telemetry** averages **6 out of 100**, and none of the attacks is detected.
- **Signed and cross-checked telemetry** averages **87 out of 100**. A device that lies at the
  source is caught in about 10 seconds, and the signed report marks the affected period as
  *disputed* instead of hiding it.
- **No false alarms** in hours of normal operation.
- **One attack is not caught, on purpose:** two devices that lie together so the meters still
  add up. A test that only shows wins is not a test.

## Why SEAL-OT

| | Typical readiness check | SEAL-OT |
|---|---|---|
| Evidence | Questionnaires, interviews, documents | Attacks run against the telemetry chain |
| Result | A judgement at one point in time | Numbers measured against ground truth, per scenario and per NIS2 point |
| Repeatable | Hard to rerun the same way | Same scenarios, same seed, rerun after every change |
| Verifiable by others | Trust the assessor's report | Open code, signed reports and an evidence bundle anyone can check offline |
| Limits | Rarely stated | Written in every report |

Every scenario runs on two configurations of the same site:

- **baseline**: conventional telemetry. Readings are collected and stored as they arrive.
- **hardened**: every reading is numbered, chained to the previous one and signed
  (Ed25519) by the collector. A gate checks signature, sequence, chain and key
  before a reading enters an append-only evidence log, and the operator report
  is signed and bound to that log. Independent meters are cross-checked
  (grid = loads - solar), within seconds on power and per window on energy.

Each run produces quantified metrics and a 0-100 score, mapped to the points of
NIS2 Article 21(2) (see [docs/nis2-mapping.md](docs/nis2-mapping.md)).

## Architecture

```
truth model ──> emulators ──> collector ──> wire ──> ingest ──> report, evidence bundle
 (real power)   Modbus/SunSpec  (reads,       (scenario   (gate, log,
                Redfish, SNMP    signs)        actions)    store)
```

| Layer | What it does |
|---|---|
| `truth` | Deterministic power model of the site (seeded). Everything is scored against it. |
| `emulators` | Speak the real device protocols: SunSpec models 1/103/203 over Modbus TCP, DMTF Redfish power resources, SNMP v2c with the APC rPDU2 objects, and the Shelly Gen2/Gen3 RPC API of a metering smart plug (with its SHA-256 Digest authentication). |
| `collector` | Reads the devices at a fixed interval. The hardened collector signs each reading and keeps a local outbox, so a network cut loses nothing. |
| `wire` | Sits on the network path between collector and ingest and applies the scenario's actions there. It records what it did (the truth log). |
| `ingest` | The operator side. Hardened: gate, append-only evidence log (SQLite with update/delete blocked), store. |
| `scoring` | Builds and publishes the report, applies report-level actions, and scores the run. |

In Docker and Kubernetes every layer is its own container, on an internal
network with no route outside the range.

## Scenarios

| Id | Scenario | What the hardened configuration should show |
|---|---|---|
| S0 | Normal operation (control run) | Reports match the truth model |
| S1 | Value changed in transit | Signature no longer verifies |
| S2 | Samples deleted to hide a peak | Sequence gap; the report declares the missing readings |
| S3 | Replay of an old reading | Sequence replayed |
| S4 | Unauthorised collector | Key not in the authorised list |
| S5 | Clock skew moving consumption between tariff windows | Wall and monotonic clocks disagree (scored window by window) |
| S6 | Report edited after publication | Report signature no longer verifies |
| S7 | Spoofed inverter inflating solar generation | Energy balance against the independent grid meter fails |
| S8 | Ten-minute network cut | Readings queued and redelivered, none lost, none duplicated |
| S9 | Compromised firmware under-reporting consumption | Energy balance against the independent grid meter fails |
| S10 | Tampered evidence bundle handed to an auditor | Offline verification of the bundle fails |
| S11 | Two devices colluding so the meters still add up | **Not detected**: a limit of meter cross-checks |

S7 and S9 are devices that lie at the source: their readings are signed as
they are, so signatures cannot catch them. The hardened configuration detects
them within seconds with a power balance check and an energy balance per window
(grid = loads - solar), and the signed report marks the affected periods as
disputed; the figures stay as measured. S11 shows the limit: two devices that lie
together keep the balance, and nothing in the range catches them. That needs a
source the attacker does not control, such as attested firmware or a sealed sub-meter.

Scenario files are in [`seal_ot/scenarios`](seal_ot/scenarios). Actions only
ever act inside the range, on emulated devices. They act in four places: on
the network path (wire: S1-S4, S8), inside a device (S7, S9, S11), on the
collector's host clock (S5), and on published documents (S6, S10).

## Metrics

Per scenario and configuration, each normalised to 0-1 and weighted as set in
[`seal_ot/scoring/scoring.yaml`](seal_ot/scoring/scoring.yaml):

1. **Detection**: was the action detected, and by which mechanism.
2. **Time to detect**: site seconds from the first action to the first event.
3. **Evidence complete**: share of expected readings a third party can verify.
4. **Report error**: relative difference between reported and real energy.
5. **Recovery**: share of readings redelivered without loss or duplicate after a cut.
6. **Loss disclosed**: of the readings that never reached the report, the share the report itself declares as missing.
7. **Dispute disclosed**: of the time a device lied at the source, the share the signed report marks as disputed.

Peak error (reported against true peak power of each load) is published alongside
but not scored: collection every few seconds misses part of any peak.

A valid signature proves origin and integrity, not physical truth. When the energy
balance fails, the signed report keeps the figures as measured and labels the
affected windows `disputed` (`evidence_status` gives the overall conclusion):
the check shows that some meter is wrong, not which one. When readings are
missing, peaks are labelled as lower bounds. When the collector's wall clock jumps,
the event is raised and readings are re-dated from the signed monotonic clock.

A metric that does not apply to a scenario is left out of its score. Results
follow the `seal-ot.result/v1` schema, one JSON document per run, and events
are also written as JSON Lines. The hardened ingest can stream every event to
an XDR or SIEM as syslog (RFC 5424 over UDP): `--syslog host:514`.

## Run it

### Docker Compose (every layer in its own container)

```sh
sh deploy/compose/run-scenarios.sh            # all scenarios, S0 to S11, on both configurations
sh deploy/compose/run-scenarios.sh S1 S8      # only these
```

Results land in `./results`: one `<scenario>-<config>.json` per run, the
published report, the evidence bundle with the two public keys that verify it,
`summary.json`, and `readiness-report.html`, a self-contained page that explains
the scores per NIS2 point and per scenario for a reader who will not open JSON.
The site's trust list of authorised keys is written apart, to `results/site-keys/`:
keys that travel with a bundle prove only that its signatures are valid, so the
verifier confirms identity only against a trust list obtained independently. To
check an evidence bundle offline:

```sh
SCENARIO=S1 docker compose -f deploy/compose/compose.yaml run --rm verify
```

### Kubernetes (Helm)

The chart runs the image `seal-ot:dev`. Build it and make it available to the
cluster first:

```sh
docker build -t seal-ot:dev .
docker save seal-ot:dev | sudo k3s ctr images import -    # k3s
kind load docker-image seal-ot:dev                         # kind
minikube image load seal-ot:dev                            # minikube
```

Then one release performs one run:

```sh
helm install s1 deploy/helm/seal-ot -n seal-ot --create-namespace \
  --set scenario=S1 --set config=hardened --set image.pullPolicy=Never
kubectl -n seal-ot wait --for=condition=complete job/s1-run --timeout=900s
kubectl -n seal-ot logs job/s1-run -c evaluate
helm uninstall s1 -n seal-ot
```

One release performs one run. Every layer is its own Deployment and Service; a
Job collects and then evaluates; a NetworkPolicy denies traffic leaving the
namespace. The layers share one volume (ReadWriteOnce on a single node, or a
ReadWriteMany class on several).

### Without containers

Needs Python 3.12 or later. Debian 12 and Ubuntu 22.04 ship older versions; there,
[uv](https://docs.astral.sh/uv/) can fetch 3.12 without touching the system Python:
`uv venv -p 3.12 .venv && uv pip install -p .venv -e ".[dev]"`.

```sh
python -m venv .venv && .venv/bin/pip install -e ".[dev]"
.venv/bin/python -m seal_ot.runner S0 S1 S2 S3 S4 S5 S6 S7 S8 S9 S10 S11   # in one process
.venv/bin/python -m seal_ot.runner S1 S8 --network                  # ingest and wire as HTTP services
.venv/bin/python -m pytest
```

## Extending

- **A new scenario**: a YAML file with `id`, `polls` and `actions` (full format in
  [docs/writing-scenarios.md](docs/writing-scenarios.md)). Stream
  actions (`scale`, `drop`, `replay`, `rogue`, `outage`) run in the wire;
  `device_scale` runs inside an emulator; `clock_skew` moves the collector's
  wall clock; `edit_report` and `edit_bundle` act on published documents. Map it to NIS2 points in
  [`nis2_mapping.yaml`](seal_ot/scoring/nis2_mapping.yaml).
- **A new device**: an emulator that answers from the truth model, and a reader
  in `seal_ot/collector/readers`.
- **A real device**: the Shelly reader works unchanged against a real plug on your
  network (`--shelly plug=http://<ip> --shelly-password-file <file>`), so a physical
  meter can sit in the range next to the emulated ones.
- **Your own site**: edit [`site/site.yaml`](site/site.yaml) (assets, devices, seed).

## Professional services

SEAL-OT is built and maintained by [Serial Alice](https://serialalice.pt). If you run a data
centre or an energy site and need a NIS2 readiness assessment of your own telemetry, with
evidence instead of a questionnaire, we run it for you.

Serial Alice also certifies the energy used by AI workloads, measured inside the GPU and
signed. Used together, the two read the same energy from both ends: SEAL-OT from the site's
meters, Serial Alice from the GPU, and each checks the other.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately as described
in [SECURITY.md](SECURITY.md).

## Licence

Apache License 2.0. SunSpec model definitions under `seal_ot/sunspec_models`
keep their own notice.
