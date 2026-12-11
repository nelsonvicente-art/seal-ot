# Changelog

## Unreleased

- The gate tells a delivery sent again apart from a replay. When the answer to a
  delivery is lost (an HTTP timeout), the hardened collector sends the same record
  again; if it is the last accepted record of that collector, unchanged, the gate
  now rejects it as `duplicate`, counts it, and raises no event. Any older record,
  or the same number with other content, is still `seq_replayed`. Found by the 72-hour
  runs in docs/results.md, where it caused 4 false alarms in 360 hours.

## 0.1.0 (2026-12-10)

First release.

- Site model of a small data centre with solar: grid meter, inverter, a server BMC
  and a rack PDU, driven by a seeded ground-truth model; a metering smart plug can be
  added, emulated or real.
- Emulators speaking SunSpec over Modbus TCP, DMTF Redfish, SNMP v2c (APC rPDU2) and
  the Shelly Gen2/Gen3 RPC API with Digest authentication.
- Baseline and hardened collectors; the hardened one numbers, chains and signs every
  reading (Ed25519) and buffers through outages.
- Ingest gate, append-only evidence log, signed operator report and offline-verifiable
  evidence bundle.
- Energy balance cross-check between independent meters, and a clock check between
  wall and monotonic time.
- Eleven scenarios and a control run (S0 to S11; S11 shows a limit the range does
  not overcome: two colluding devices), scored 0 to 100 on seven metrics and
  mapped to NIS2 Article 21(2), with peak error published alongside.
- Signed reports carry an evidence status: windows are corroborated, disputed or
  unchecked by the energy balance; peaks are lower bounds when readings are missing.
- A wall-clock jump is detected and readings are re-dated from the signed monotonic clock.
- Readiness report (self-contained HTML) and syslog output (RFC 5424 over UDP).
- Docker Compose (one container per layer) and a Helm chart.
- Cross-check tool comparing GPU and CPU energy counters with a wall meter.
