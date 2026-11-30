# Mac Bastion (`mac-bastion`) — Product Engineering Workspace

- **Axiloom Board:** `Mac Bastion` (`mac-bastion`, `proj_xqgisz7wvigfq23tcoa52pgrhi`), bound via local `.axiloom.json` (gitignored).
- **Lead Role Profile:** `tech-lead (ap-role-tech-lead)` running on **Neon (`gemini-4-neon-xhigh`, `effort: xhigh`)** supervised under `archon-sanctuary`.
- **Orientation:** Run `axiloom guide --with-status`, `axiloom validate --strict`, and `archon-sanctuary guide` at session start.

## Product Scope vs. Host Sysadmin Boundary
- **Strictly Product Engineering:** This repository owns the code, specs, conformance vectors, and tests for the **Mac Bastion** software suite (`mac-firewall`, `apps/netfilter`, `mac-keyvault`, `mac-keyvault-kek`, `mac-security`, `mac-safari-session`, `mac-chrome-session`, `mac-browser-site`, `mac-policy-journal`).
- **Not Host Sysadmin:** Live operational administration of `m1max` and `work-mac`, SSH/tmux management on `work-mac`, live firewall rule deployment, live `tun-wave` VPN operation, and VM runner hosting belong to **`sysadmin-lead`** in `/Users/alexis/src/local-sysadmin` (on the **`Host Sysadmin & Fleet Ops` (`sysadmin`)** Axiloom board), NOT to `mac-bastion-lead`.
- **Offload Heavy Tests:** Offload `go test -race ./...` suites to `work-mac` over SSH (`rsync` + `ssh work-mac ...`) so `m1max` stays unloaded.
