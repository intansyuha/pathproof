# PathProof Report

Generated: 2026-11-21T22:20:19.416878+00:00
Baseline snapshot: `golden`
Remediated snapshot: `remediated`

**Closure rate** (of paths open in baseline): 50%
**Accuracy vs. ground truth**: 100%

| Scenario | Baseline | Remediated | Closed? | Matches ground truth? |
| --- | --- | --- | --- | --- |
| S4: AD ACL abuse to domain (DCSync) | open | closed | yes | yes |
| S2: helpdesk reset to cloud admin (hybrid) | open | open | no | yes |

## Evidence
### S4: AD ACL abuse to domain (DCSync) (`lab-s4-ad-acl-dcsync`)
- Baseline: Path found in graph (live validation skipped; run with --live once lab is connected).
- Remediated: No matching path found in graph.
- Ground truth notes: S4: contractor01 -GenericAll-> svc-backup -DCSync-> pathproof.lab. Remediation under test tonight: remove contractor01's GenericAll on svc-backup (dsacls ... /R contractor01). Expected CLOSED in the remediated graph.

### S2: helpdesk reset to cloud admin (hybrid) (`lab-s2-hybrid-helpdesk`)
- Baseline: Path found in graph (live validation skipped; run with --live once lab is connected).
- Remediated: Path found in graph (live validation skipped; run with --live once lab is connected).
- Ground truth notes: S2: helpdesk01 -MemberOf-> Helpdesk-Team -ForceChangePassword-> farid(AD) -SyncedTo-> farid(cloud) -HasRole-> User Administrator. NOT remediated in tonight's run (only S4 was fixed), so it is expected to stay OPEN - this shows PathProof correctly tells a fixed path from an unfixed one. Change this to true once S2 is also remediated.
