# Sample set 5: hijacked helpdesk account (FAKE data)

Everything here is made up so the `drift` command can be demoed
before the real lab exists. Story:

1. `golden_graph.json`: the lab while known clean.
2. Someone steals `helpdesk01`'s password. Using it they add the
   account to Server-Admins, grant it replication (DCSync) rights on
   the domain, give its synced cloud identity the Privileged Role
   Administrator role, and add a secret to the HR-Portal app.
3. Meanwhile IT does one legitimate change: onboards `newhire01`
   (ticket CHG-1021, in `approved_changes.json`).
4. `current_graph.json`: the lab after both.
5. `logs.json`: trimmed Windows/Entra events. Note the app-secret
   change has NO log entry on purpose, to show UNEXPLAINED vs
   CORROBORATED.

Expected result: newhire01 = EXPECTED; Server-Admins add, DCSync
rights and the role = CORROBORATED; app secret = UNEXPLAINED; new
reach to tier-0: helpdesk01 -> lab.local. Exit code 2.
