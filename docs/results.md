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

## Reproduce

```sh
sh deploy/compose/run-scenarios.sh      # one full run; results in ./results
```
