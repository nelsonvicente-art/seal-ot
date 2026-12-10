# Security policy

SEAL-OT is a test range: it emulates devices and attacks them on purpose. Its
emulators and its baseline configuration are deliberately weak, and those
weaknesses are not vulnerabilities.

Please report a vulnerability if it affects:

- the hardened collector, the ingest gate or the evidence log (a way to get a
  forged, replayed or edited reading accepted without an event);
- offline verification of an evidence bundle or a signed report;
- the containers or the Helm chart (for example a way to escape the range's network).

Report it privately through GitHub's **private vulnerability reporting**
(the "Report a vulnerability" button in the repository's Security tab). Please
do not open a public issue for it. We aim to acknowledge reports
within five working days.

Do not run SEAL-OT against equipment you do not own or are not allowed to test.
