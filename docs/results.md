# Results of SEAL-OT 0.1.0

Five independent runs of every scenario on both configurations, in containers
(Docker Compose, one container per layer), each run on its own clean virtual
machine: Debian 12, 4 vCPU, 16 GB (Google Cloud e2-standard-4, europe-west4).
Source commit `de9bb91`; every result document records its commit and a hash of
the scoring rules. Same site and seed in every run: the variation below comes
from real timing (threads, network, scheduling), not from the site model.

Score: mean over the five runs, with the lowest and highest in brackets.
Detected: hardened runs in which an event of an expected kind, naming the
attacked device and within the attack period, was raised. Time: median over the
hardened runs that detected.

| Scenario | | Baseline | Hardened | Detected | Time to detect |
|---|---|---|---|---|---|
| S0 | Normal operation (control run) | 49.2 (48.5–49.8) | 98.7 (98.1–99.5) | 0/5 | – |
| S1 | Value changed in transit | 0.0 (0.0–0.0) | 94.7 (94.2–95.3) | 5/5 | 1 s |
| S2 | Samples deleted to hide a peak | 19.9 (19.8–19.9) | 98.4 (98.3–98.6) | 5/5 | 2 s |
| S3 | Replay of an old reading | 23.9 (23.3–24.7) | 95.4 (94.5–96.3) | 5/5 | 1 s |
| S4 | Unauthorised collector | 0.0 (0.0–0.0) | 99.1 (98.6–99.7) | 5/5 | 2 s |
| S5 | Clock skew shifting consumption between tariff windows | 0.0 (0.0–0.0) | 99.1 (98.5–99.6) | 5/5 | 1 s |
| S6 | Report edited after publication | 0.0 (0.0–0.0) | 98.9 (97.9–99.8) | 5/5 | 0 s |
| S7 | Spoofed inverter inflating solar generation | 0.0 (0.0–0.0) | 79.7 (79.6–79.7) | 5/5 | 11 s |
| S8 | Collector outage and redelivery | 24.7 (24.6–25.0) | 99.1 (98.7–99.7) | 0/5 | – |
| S9 | Compromised firmware under-reporting consumption | 0.0 (0.0–0.0) | 79.7 (79.7–79.7) | 5/5 | 10 s |
| S10 | Tampered evidence bundle handed to an auditor | 0.0 (0.0–0.0) | 98.6 (98.4–98.8) | 5/5 | 0 s |
| S11 | Two devices colluding so the meters still add up | 0.0 (0.0–0.0) | 20.0 (20.0–20.0) | 0/5 | – |

Mean over the attack scenarios (S1–S11): **hardened 87.5, baseline 6.2**.

## Reading these numbers

- **Stable:** no hardened scenario moved by more than about 2 points between runs.
- **S8 is an outage, not an attack.** It is scored on recovery and disclosure,
  not detection.
- **S7 and S9 stay near 80.** The lying device is detected within seconds and the
  signed report marks the period as disputed, but the figures stay as measured,
  so the energy error remains.
- **S11 is a limit, by design.** Two devices that lie together keep the energy
  balance, and nothing in the range detects them. It pulls the mean down on
  purpose.
- **Machine load matters.** Runs on a busy development laptop moved by up to
  3 points and slowed detection; published campaigns run on clean machines.

## Thirty seeds on a second cloud

The same campaign with 30 different site seeds (1001 to 1030), three seeds per
virtual machine on ten clean machines: Ubuntu 24.04, 4 vCPU, 16 GB (Microsoft
Azure Standard_D4as_v5, Sweden Central), Docker Compose. Source commit `bb9b482`,
scoring rules `b202fcc5355efc9a`. Each seed changes the site's power profile, so
this measures how the results depend on the site as well as on timing.

| Scenario | Baseline | Hardened | Detected | Time to detect |
|---|---|---|---|---|
| S0 | 49.4 (48.8–49.9) | 99.4 (98.7–99.9) | 0/30 | – |
| S1 | 0.5 (0.0–1.3) | 94.7 (93.4–95.4) | 30/30 | 1 s |
| S2 | 19.9 (19.6–20.0) | 98.6 (98.3–99.4) | 30/30 | 1 s |
| S3 | 24.2 (22.9–24.8) | 95.7 (95.0–96.3) | 30/30 | 1 s |
| S4 | 0.2 (0.0–1.0) | 99.2 (98.4–99.9) | 30/30 | 2 s |
| S5 | 0.0 (0.0–0.0) | 99.4 (98.8–99.8) | 30/30 | 1 s |
| S6 | 0.2 (0.0–0.8) | 99.2 (97.9–99.9) | 30/30 | 0 s |
| S7 | 0.0 (0.0–0.0) | 79.4 (71.2–79.8) | 30/30 | 11 s |
| S8 | 24.8 (24.5–24.9) | 98.7 (97.9–99.9) | 0/30 | – |
| S9 | 0.0 (0.0–0.0) | 79.7 (79.5–79.7) | 30/30 | 10 s |
| S10 | 0.3 (0.0–0.7) | 99.5 (98.8–99.9) | 30/30 | 0 s |
| S11 | 0.0 (0.0–0.0) | 20.0 (20.0–20.0) | 0/30 | – |

Mean over the attack scenarios (S1–S11): **hardened 87.7, baseline 6.4**. Across
the 30 seeds the hardened mean stays between 87.0 and 87.9 (standard deviation
0.16), the baseline between 6.2 and 6.6. One S7 run (seed 1017) scored 71.2: the
attack was detected after 264 s instead of about 11 s. The disputed period still
started where the shift began, so only 3.7 s of false readings were left
unmarked; the lower score comes from the late detection. We are looking into why
the detector took longer on this seed.

## Long runs without an attack

Five runs of normal operation, each 72 hours of site time (51,840 readings per
device at 5 s, run 30 times faster than real time), hardened configuration, one
clean machine each (same Azure type), seeds 2001 to 2005, commit `bb9b482`.

| | Result |
|---|---|
| Score | 100 in all five |
| Evidence complete | 100% in all five |
| Report error | below 0.001% in all five |
| Honest readings marked as disputed | 0 |
| Events | 4 in 360 hours, in three of the five runs |

All four events were the same thing: `seq_replayed` on a record the gate had
already accepted, unchanged. The collector had sent it, the answer took longer
than its 5 s timeout, so it sent the same record again. Nothing was lost or
changed, but it was reported as an attack: a false alarm about once every 90
hours. Since then the gate treats the last record sent again unchanged as a
duplicate, counted but not raised as an event, and still reports any older record
as a replay (see CHANGELOG). The next long runs measure the fixed version.

## Reproduce

```sh
sh deploy/compose/run-scenarios.sh      # one full run; results in ./results
```

To use another seed, change `seed:` in `site/site.yaml` before the run.
