# PathProof drift report

- Golden snapshot: `golden (clean lab, 2026-11-20)`
- Current snapshot: `current (after helpdesk01 was hijacked, 2026-11-21)`
- Log entries loaded: 5

## Summary

| Verdict | Count |
|---|---|
| EXPECTED | 2 |
| UNEXPLAINED | 1 |
| CORROBORATED | 3 |

**Overall:** SUSPICIOUS DRIFT, investigate

## New reach to tier-0

| Principal | Reaches | Path | Verdict |
|---|---|---|---|
| helpdesk01@lab.local | lab.local | helpdesk01@lab.local -> lab.local | CORROBORATED |
| helpdesk01@lab.local | Privileged Role Administrator | helpdesk01@lab.local -> helpdesk01@pathprooflab.onmicrosoft.com -> Privileged Role Administrator | CORROBORATED |
| helpdesk01@pathprooflab.onmicrosoft.com | Privileged Role Administrator | helpdesk01@pathprooflab.onmicrosoft.com -> Privileged Role Administrator | CORROBORATED |

## Changes since golden snapshot

| Change | Verdict | Approval | Log evidence |
|---|---|---|---|
| new ADUser newhire01@lab.local | EXPECTED | CHG-1021 New staff onboarding | windows event 4720 at 2026-11-20T10:02:00+08:00: itadmin@lab.local -> newhire01@lab.local |
| helpdesk01@lab.local -[GetChangesAll]-> lab.local | CORROBORATED |  | windows event 5136 at 2026-11-21T01:20:00+08:00: helpdesk01@lab.local -> lab.local |
| helpdesk01@lab.local -[MemberOf]-> Server-Admins | CORROBORATED |  | windows event 4728 at 2026-11-21T01:14:00+08:00: helpdesk01@lab.local -> helpdesk01@lab.local (Server-Admins) |
| helpdesk01@pathprooflab.onmicrosoft.com -[AddSecret]-> HR-Portal | UNEXPLAINED |  |  |
| helpdesk01@pathprooflab.onmicrosoft.com -[HasRole]-> Privileged Role Administrator | CORROBORATED |  | entra "Add member to role" at 2026-11-21T01:31:00+08:00: helpdesk01@pathprooflab.onmicrosoft.com -> helpdesk01@pathprooflab.onmicrosoft.com (Privileged Role Administrator) |
| newhire01@lab.local -[MemberOf]-> All-Staff | EXPECTED | CHG-1021 New staff onboarding | windows event 4728 at 2026-11-20T10:03:00+08:00: itadmin@lab.local -> newhire01@lab.local (All-Staff) |

## Removed since golden snapshot (for review)

None.
