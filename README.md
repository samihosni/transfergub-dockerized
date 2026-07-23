# FEX — File Exchange API Hub

Secure file-exchange platform for sharing files stored on Lustre, across
5 RHEL VMs, supporting AD-authenticated internal users, VCC approvers,
and external third-party (3P) users via a request/approval workflow.

## Repo structure

```
FexRepo/
├── VM1_folder_APIHUB-POSTGRESQL/           se01fz99fxa003 (10.72.195.196)
├── VM2_folder_DATAMOVER/        se01fz99fxd003 + se01fz99fxd004 (HA pair, VIP 10.72.195.209)
├── VM3_folder_EXTERNAL/         se01fz99fxf003 (10.72.195.164)
└── VM4_folder_INTERNAL_MONGODB/ se01fz99fxm003 (10.72.195.200)
```

Each VM folder contains everything needed to deploy/redeploy that specific
host: application code, nginx configs, systemd unit files, and any
host-specific scripts. See each folder's own README/DEPLOY_NOTES for
host-specific gotchas discovered during development.

## ⚠️ Before you push to GitLab

1. **Check `.gitignore` is respected** — secrets (`.env`, `ca.key`,
   `server.key`) must never be committed. See `.gitignore` at repo root.
2. **`main.py` on VM1 is a placeholder** — pull the live file from
   `se01fz99fxa003:/opt/fex/app/main.py` before your first real commit.
   See `VM1_folder_APIHUB/app/README_IMPORTANT.md`.
3. **Rotate any secret that appeared in chat/logs during development**
   (the demo Postgres password, session/CSRF secrets, etc.) before this
   touches anything beyond a lab.

## Architecture summary

- **Internal users** (AD/LDAP, roles VCC_USER/ZA_USER) browse their own
  Lustre directory via the internal portal, generate links directly
  (HTTPS / WebDAV / TAR.GZ zero-copy archive).
- **3P users** (local Postgres accounts, role 3P_USER) browse their own
  directory via the external (internet-facing) portal, but can only
  *request* access — a VCC user must approve before a real link/token
  is generated.
- **Datamover HA pair** serves actual file I/O from Lustre, fronted by a
  floating VIP with a shared multi-SAN TLS certificate for failover-safe
  hostname verification.
- All inter-VM and external traffic is HTTPS, using a local self-signed
  CA (see `VM4_folder_INTERNAL_MONGODB/ca/`).

## ⚠️ Known security limitation — read before any production conversation

File access is **not** currently enforced against real Lustre ACLs at the
OS level. nginx serves all files as a generic system user; the only
access control today is (a) MongoDB query filtering for what appears in
the UI, and (b) per-user scoped, expiring tokens. A bug in token issuance
logic could result in a token pointing at a file the requester was never
authorized to read by the actual filesystem permissions. See the full
security assessment doc (shared separately with the Solution Architect)
for the complete list of items — this is the most important one and
should block any production rollout until addressed.

## Demo-only conveniences explicitly NOT meant for production
- `seed_metadata.py` does NOT auto-fix file permissions . If files aren't readable by nginx in your environment, fix that
  via proper ACL-aware serving, not blanket chmod.
- The local self-signed CA is fine for a lab; production needs a properly
  managed PKI (Vault, enterprise CA, or public CA for the external-facing
  cert at minimum).
