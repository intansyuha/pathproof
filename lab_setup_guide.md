# PathProof — Lab Setup Guide

This is the week 1–4 build plan for the hybrid AD–Entra ID lab, plus the
feasibility checklist to run before you commit to Scenarios 1–4 in the
proposal. Everything here uses free or already-licensed tools.

---

## 1. What you're building

```
[Hypervisor on your laptop]
  ├─ VM: DC01   — Windows Server, Domain Controller (forest root)
  ├─ VM: CLIENT01 — Windows 10/11, domain-joined, your "victim" workstation
  └─ VM: SYNC01 — Windows Server, runs Microsoft Entra Connect Sync
                   (can be combined with DC01 on a low-RAM machine)
            |
            |  (sync)
            v
   Microsoft Entra ID tenant (free/dev — see Section 3)
```

All three VMs sit on an **internal/host-only virtual network**, not
bridged to your home network or the internet, except for the one-way
outbound connection Entra Connect needs to reach Microsoft's sync
endpoints. Only synthetic accounts and test data live here.

## 2. Hardware and hypervisor

| Resource | Minimum | Comfortable |
| --- | --- | --- |
| RAM | 8 GB (combine DC01+SYNC01, run CLIENT01 only when needed) | 16 GB |
| Disk | 60 GB free (thin-provisioned VMs) | 100 GB |
| Hypervisor | VirtualBox (free) | VirtualBox or VMware (check current personal-use license terms) |

If RAM is tight: combine the DC and the Entra Connect Sync server into
one VM (this is a legitimate small-business pattern), and only power on
CLIENT01 when you need to demonstrate the victim's perspective.

## 3. Getting a free Entra ID tenant

Do **not** plan around the Microsoft 365 Developer Program's E5
sandbox — eligibility is currently restricted to specific program
memberships (ISV Success Program, Visual Studio subscribers, etc.) and
most individual students won't qualify.

Use the documented fallback instead:
1. Create a free Microsoft/Azure account (a personal Outlook/Hotmail
   address is fine).
2. Sign up for an **Azure free account** (no credit card charge for the
   free tier, though a card may be required for identity verification —
   confirm current terms on Microsoft's site before starting).
3. From the Azure Portal, create a **new Microsoft Entra tenant**. This
   gives you a `<yourname>.onmicrosoft.com` tenant with a free Entra ID
   plan, sufficient for Connect Sync, Conditional Access basics, and
   PIM-light testing.
4. Separately, check whether your MMU email qualifies for **Microsoft
   Azure for Students** (ask your faculty/IT) — this can give you Azure
   credits for the VMs themselves if you choose to host them in Azure
   instead of locally. Confirm current eligibility on Microsoft's site;
   terms change.

## 4. Windows evaluation media

Use Microsoft's official evaluation ISOs for:
- Windows Server (for DC01 and SYNC01)
- Windows 10/11 Enterprise evaluation (for CLIENT01)

These are time-limited (90–180 days depending on edition) — plenty for
one FYP term, but check the current eval period on Microsoft's
download page before you build, and note the expiry in your lab
documentation.

## 5. Build order

1. **DC01**: Install Windows Server, promote to a new forest
   (`lab.local` or similar), create 2–3 synthetic user accounts and a
   handful of groups (including one deliberately over-privileged group
   for Scenario 4 if you build it).
2. **Entra Connect Sync**: Install Microsoft Entra Connect on SYNC01
   (or DC01 if combined). Point it at your free Entra ID tenant from
   Section 3. Run an initial sync with password hash sync enabled —
   this is the default and the configuration most real organisations
   use, and the one Storm-0501 abused.
3. **CLIENT01**: Domain-join to `lab.local`, confirm a synced user can
   sign in with the same credentials against Entra ID (test at
   portal.azure.com or myaccount.microsoft.com).
4. **BloodHound CE**: Install via `bloodhound-cli` (Docker-based) on
   your laptop or a 4th lightweight VM. Confirm you can run SharpHound
   against `lab.local` and AzureHound against your Entra tenant, and
   that both ingest into the same BloodHound CE graph showing hybrid
   attack paths.

## 6. Week 1–2 feasibility checklist

Run this **before** finalising which scenarios go in the proposal.
Microsoft periodically hardens these techniques, so confirm each still
reproduces against a freshly built, fully-patched lab.

| Scenario | What to test | Pass/fail criteria |
| --- | --- | --- |
| 1. Entra Connect Sync account compromise | From a compromised DC-level account, attempt to read/extract the Entra Connect sync account's credentials (e.g. via the Entra Connect database or LSASS) | You can authenticate as the sync account against Entra ID |
| 2. Attribute-based escalation | Modify a trusted synced attribute (e.g. `extensionAttribute` or similar) on a low-privilege synced account; wait for a sync cycle | The modified attribute reflects in Entra ID and, if a dynamic group rule is configured on it, the account is added to the target group |
| 3. Hard/soft-match takeover | Attempt to create an on-prem account that hard- or soft-matches an existing cloud-only account | Confirm current patch level — Microsoft has hardened this; if it no longer works on default settings, document that explicitly as a (still valid) finding and treat the scenario as "mitigated by default" or substitute a documented variant |
| 4. AD ACL abuse (optional) | Grant a test account GenericAll/WriteDACL on another, then escalate | Standard CRTP-level AD escalation — should reliably work |

**If a scenario fails:** don't force it. Document why (e.g. "Microsoft's
July 2025 hardening of the DSA role permissions closes this by
default in our build"), note it as a limitation, and either substitute
Scenario 4 or narrow to 3 scenarios. This is a legitimate and
defensible research finding, not a failure of the project.

## 7. Safety checklist (do this before any exploitation step)

- [ ] VM network is host-only/internal, not bridged to your home LAN
- [ ] Entra ID tenant is a free/dev tenant created solely for this
      project (never an existing organisational tenant, including
      FIRMUS's)
- [ ] All accounts are synthetic (no real names, no real personal data)
- [ ] No destructive payloads (no ransomware simulation beyond
      read/write proof-of-concept, no real data exfiltration)
- [ ] Supervisor has been informed of the lab boundary in writing
- [ ] You have a way to snapshot/revert each VM (hypervisor snapshots)
      before each attack-scenario run, so you can re-run cleanly

## 8. Useful references

- BloodHound CE quickstart: https://bloodhound.specterops.io/get-started
- Microsoft Entra Connect docs: https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/
- Free Entra tenant fallback (eligibility discussion): https://learn.microsoft.com/en-in/answers/questions/5835946/request-for-manual-re-evaluation-of-microsoft-365
