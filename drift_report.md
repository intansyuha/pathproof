# PathProof drift report

- Golden snapshot: `golden`
- Current snapshot: `current`
- Log entries loaded: 1

## Summary

| Verdict | Count |
|---|---|
| EXPECTED | 0 |
| UNEXPLAINED | 0 |
| CORROBORATED | 1 |

**Overall:** SUSPICIOUS DRIFT, investigate

## New reach to tier-0

None.

## Changes since golden snapshot

| Change | Verdict | Approval | Log evidence |
|---|---|---|---|
| HELPDESK01@PATHPROOF.LAB -[MemberOf]-> SERVER-ADMINS@PATHPROOF.LAB | CORROBORATED |  | windows event 4728 at 2026-11-21T14:06:07+08:00: Administrator -> helpdesk01@pathproof.lab (server-admins@pathproof.lab) |

## Removed since golden snapshot (for review)

None.
