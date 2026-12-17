# Phase 3 ecosystem risk brief

Loss values rest on assumed event rates (see phase3/model.py). Use them to rank, not as forecasts.

## Outage: expected weighted journey loss 0.0000 (exact)

## Compromise: expected weighted journey loss 0.9423 (exact)
- patch_cve on CVE-2020-11022: leverage 0.1028 (NetBanking) [ev_2f6a97de37d0b2d5cbb932f6, ev_f8f51eeeb6b20058424585fc]
- patch_cve on CVE-2019-11358: leverage 0.0736 (NetBanking) [ev_ccdd4401bc2ec19984253184, ev_f8f51eeeb6b20058424585fc]
- patch_cve on CVE-2020-11023: leverage 0.0700 (NetBanking) [ev_1c9b5da7823538b5c4e34e5e, ev_f8f51eeeb6b20058424585fc]
- patch_cve on CVE-2015-9251: leverage 0.0137 (NetBanking) [ev_b239458d47628f2e7a7e3b59, ev_f8f51eeeb6b20058424585fc]

## Concentration (one provider upstream of 2+ journeys)
- none found in the evidence available

## Summary (local LLM)

The security team identifies multiple CVEs related to NetBanking operations that have been compromised, with the highest leverage being CVE-2020-11022 (0.1028). All interventions involve patching the vulnerabilities, and evidence supports these actions through specific evidence IDs. The concentration metric is not available.

Evidence: ev_2f6a97de37d0b2d5cbb932f6, ev_f8f51eeeb6b20058424585fc, ev_ccdd4401bc2ec19984253184, ev_1c9b5da7823538b5c4e34e5e, ev_b239458d47628f2e7a7e3b59
