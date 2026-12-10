# Assurance backlog

The goal is not a perfect score: it is that no conclusion SEAL-OT emits is
stronger than the evidence behind it, and that the loss of trust is visible.
Items come from external reviews of the readiness report (December 2026).
Status is what the code does today, with the test that shows it.

## P0: before presenting results as end-to-end trust

| Item | Status |
|---|---|
| Disputed data carried to the final result, originals kept | **Done.** Signed report windows are `corroborated`, `disputed` or `unchecked`; figures kept as measured (`test_a_device_lying_at_the_source_is_caught_by_the_energy_balance`). Propagation into a Serial Alice certificate: not yet. |
| Detection, containment, recovery and residual impact kept apart | **Done** in the readiness report (`test_four_parts_keep_detection_apart_from_residual_impact`). |
| Only detections related to the attack count | **Done** for event kind (`expect` per scenario; `test_only_expected_events_count_as_detection`). Matching the affected asset and time window: not yet. |
| Comparable runs | **Partly.** Each result records version, commit and a hash of the scoring rules. Network-mode runs are not bit-for-bit repeatable (real threads and timing): one scenario moved 3 points between runs of the same commit. |
| Signature validity kept apart from key authorisation | **Done.** Without a trust list the verifier says "identity not confirmed"; an attacker's re-signed bundle fails against the site's trust list (`test_a_resigned_bundle_with_the_attackers_own_keys_is_not_an_authorised_origin`). |
| Behaviour with tampered artefacts | **Done** for S6/S10: the altered copy is refused and the signed original stands; the report says so. |

## P1: defensible metrics

| Item | Status |
|---|---|
| Peak as a result in S2 | **Done.** Peak error published against the control run; peaks labelled lower bounds when readings are missing. |
| Time reconstruction in S5 | **Partly.** Readings are re-dated from the signed monotonic clock, originals unchanged in the log (`test_clock_skew_reanchor_keeps_the_evidence_and_redates_it`). Drift, restarts and windows without enough time reference: not yet. |
| How disputes are delimited | **Documented:** retroactive to the start of the ~5-minute balance window that failed. Falsified-but-unmarked and legitimate-but-marked periods are not yet published separately. |
| Aggregate score reproducible | **Partly.** Formula, weights and limits published; weight sensitivity not yet shown. |
| NIS2 wording | **Done:** "results of the scenarios associated with each point", with the scenarios listed and the unassessed parts stated. |
| False positives and variability | **Started.** 6 seeds × 400 readings of the control run (about 3 h 20 min of benign site time): 0 alerts. This first sweep found that the energy window check raised false disputes when meters were read at different moments; counters are now interpolated to common boundaries. Target remains 30 seeds per scenario and configuration and 72 h of benign operation. |
| Technical vs operational latency | **Not yet.** Times are ingest site time. |

## Detection speed

A CUSUM on the instantaneous power residual (grid − (loads − solar)), normalised
by the expected noise, raises `power_balance` in about 10 s in S7 and S9 (was
~245 s with the 5-minute energy window alone). Shifts below about twice the noise
(roughly 6% of the load on this site) are left to the energy window check.

## P2: robustness and integration

| Item | Status |
|---|---|
| Persistence and redelivery failures (long cuts, restart mid-write, full disk, duplicates) | Outage and redelivery tested (S8); the rest not yet. |
| Key life cycle (rotation, revocation) | Not yet. |
| Combined attacks (e.g. collusion of two devices that keeps the balance) | Not yet. Needs an independent source such as attested firmware or a sealed sub-meter. |
| Physical equipment | Started: the Shelly reader works against a real plug; GPU/CPU/wall cross-check tool. |
| Serial Alice end to end (reading → workload → evidence → certificate → verification) | Not yet. |
| Attribution between overlapping workloads | Not yet in SEAL-OT. |

## Proposals deliberately not taken

- **Correcting S7/S9 energy by trusting the grid meter.** It would lower the
  scored error, but it assumes the grid meter is honest: if it is the one that
  lies, or two devices collude, the report would publish a wrong correction
  with the confidence of a measurement. A reconciled estimate may be added
  later only as a separately labelled, unscored estimate.
