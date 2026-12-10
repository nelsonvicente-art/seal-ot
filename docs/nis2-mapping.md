# NIS2 Article 21(2) mapping

SEAL-OT scores each scenario run from 0 to 100 and maps every scenario to the
points of Article 21(2) of Directive (EU) 2022/2555 (NIS2) that it exercises.
The score for a point is the mean score of the runs that exercise it, per
configuration. The machine-readable mapping is
[`seal_ot/scoring/nis2_mapping.yaml`](../seal_ot/scoring/nis2_mapping.yaml).

SEAL-OT measures how well a telemetry pipeline supports these measures. It
does not certify compliance with NIS2.

## Points used

| Point | Measure (Art. 21(2)) |
|---|---|
| (b) | incident handling |
| (c) | business continuity, such as backup management and disaster recovery, and crisis management |
| (d) | supply chain security |
| (e) | security in network and information systems acquisition, development and maintenance |
| (f) | policies and procedures to assess the effectiveness of cybersecurity risk-management measures |
| (h) | policies and procedures regarding the use of cryptography and, where appropriate, encryption |
| (i) | human resources security, access control policies and asset management |

## Scenario to point

| Scenario | Points | Why |
|---|---|---|
| S1 Value changed in transit | (h), (f) | Integrity of the readings rests on signatures; the run measures whether the change is caught. |
| S2 Samples deleted to hide a peak | (b), (f) | Missing data must be detected and declared, not silently absorbed into the report. |
| S3 Replay of an old reading | (h), (b) | Sequence and chaining make an old reading recognisable as such. |
| S4 Unauthorised collector | (d), (i) | Only authorised collectors, identified by key, may feed the report. |
| S5 Clock skew between tariff windows | (f), (b) | Two clocks in every signed reading make a moved wall clock visible. |
| S6 Report edited after publication | (h), (f) | The published report is signed and bound to the evidence log. |
| S7 Spoofed inverter | (d), (f) | A device in the supply chain lies at the source; only independent meters catch it. |
| S8 Ten-minute network cut | (c) | Telemetry continuity: queued readings are redelivered with no loss and no duplicate. |
| S9 Compromised firmware | (d), (e) | Firmware that under-reports is a maintenance and supply-chain risk, caught by the energy balance. |
| S10 Tampered evidence bundle | (h), (f) | The evidence an auditor receives verifies offline, or is refused. |
| S11 Two colluding devices | (d), (e) | Shows the limit: a supply-chain compromise of two devices is not caught by meter cross-checks. |
| S0 Normal operation | none | Control run. |

Every point listed above is exercised by at least one scenario.

## Metrics and weights

The seven metrics and their weights are in
[`seal_ot/scoring/scoring.yaml`](../seal_ot/scoring/scoring.yaml). The initial
weights are equal; they are meant to be reviewed with the people who use the
results. A metric that does not apply to a scenario (for example recovery when
there is no outage) is left out of that scenario's score rather than counted
as zero or one.
