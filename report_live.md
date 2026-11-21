# PathProof Report

Generated: 2026-10-25T19:35:43.736375+00:00
Baseline snapshot: `baseline`
Remediated snapshot: `remediated`

**Closure rate** (of paths open in baseline): 100%
**Accuracy vs. ground truth**: 25%

| Scenario | Baseline | Remediated | Closed? | Matches ground truth? |
| --- | --- | --- | --- | --- |
| Entra Connect Sync account compromise | open | closed | yes | yes |
| Attribute-based cloud escalation | closed | closed | no | **no** |
| Hard/soft-match identity takeover | closed | closed | no | **no** |
| AD ACL abuse to Domain Admin | closed | closed | no | **no** |

## Evidence
### Entra Connect Sync account compromise (`scenario-1-entra-connect-sync`)
- Baseline: DEMO: successfully authenticated as sync account and confirmed Global Administrator role held | regression: DEMO: delta sync cycle completed without permission errors
- Remediated: No matching path found in graph.
- Ground truth notes: Planted: attacker -> on-prem sync account -> cloud sync account -> Global Admin role. Remediation: DSA role permissions restricted, removing the HasRole edge.

### Attribute-based cloud escalation (`scenario-2-attribute-escalation`)
- Baseline: live_validate not implemented (lab not yet connected — see scenario docstring) | regression: check_regression not implemented (lab not yet connected)
- Remediated: No matching path found in graph.
- Ground truth notes: Planted: low-priv user synced attribute pushes them into a sensitive dynamic group. Remediation: dynamic group rule tightened / attribute removed from sync scope. The unrelated legitimate sync path (s2-legit-*) is left untouched to test for regression.

### Hard/soft-match identity takeover (`scenario-3-hard-soft-match`)
- Baseline: live_validate not implemented (lab not yet connected — see scenario docstring) | regression: check_regression not implemented (lab not yet connected)
- Remediated: live_validate not implemented (lab not yet connected — see scenario docstring) | regression: check_regression not implemented (lab not yet connected)
- Ground truth notes: Deliberately left OPEN in the sample remediated graph to exercise PathProof's 'still open' reporting path. In the real lab this may turn out to be 'mitigated by default' on a current-patched tenant (see lab_setup_guide.md Section 6) -- if so, update this entry to closed_after_remediation: true once confirmed.

### AD ACL abuse to Domain Admin (`scenario-4-ad-acl-abuse`)
- Baseline: live_validate not implemented (lab not yet connected — see scenario docstring) | regression: check_regression not implemented (lab not yet connected)
- Remediated: No matching path found in graph.
- Ground truth notes: Planted: GenericAll grant on an intermediate account that is a member of Domain Admins. Remediation: the intermediate account's Domain Admins membership is removed (ACL/membership corrected).
