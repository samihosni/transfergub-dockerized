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
└── VM4_folder_INTERNAL/         se01fz99fxm003 (10.72.195.200)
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
- **3P users** (directory accounts, role 3P_USER) receive curated **Shares**
  via the external portal — browsing and downloading served **setuid as
  themselves** (kernel-enforced). They cannot create or edit shares; they can
  submit **change-requests** (new share, or changes to one they hold) that a
  VCC reviews and applies with the normal share tools. *(Note: this README
  predates the current dockerized, setuid architecture and the 4-VM/Shares
  model — treat `docs/shares/shares-user-flow.md` as authoritative until it is
  refreshed.)*
- **Datamover HA pair** serves actual file I/O from Lustre, fronted by a
  floating VIP with a shared multi-SAN TLS certificate for failover-safe
  hostname verification.
- All inter-VM and external traffic is HTTPS, using a local self-signed
  CA (see `VM4_folder_INTERNAL/ca/`).

## Access control — kernel-enforced, setuid

File access **is** enforced against the real filesystem ACLs at the OS
level. Every browse, download, archive, and WebDAV read is served by the
**setuid `storage-broker`**, which forks and drops to the **caller's own
uid/gid** before touching the filesystem — so a POSIX/NFS ACL denial is a
clean 403 and the platform cannot hand over a byte the recipient's own
account can't read. Scoped, expiring tokens gate *discovery and routing*;
the **kernel** is the final authority on the bytes. The smoke suite proves
this (an ACL-blocked download and a path-escape both return 403). See
`docs/shares/shares-user-flow.md` (§1, §7.3, §10) for the full model.

> **Historical note (was a blocker, now resolved):** an earlier design had
> nginx serve every file as a single generic system user, with the only
> access control being per-user scoped tokens — so a token-issuance bug
> could point at a file the requester was never authorized to read. That
> design was replaced by the setuid storage daemon above; the kernel now
> enforces the actual filesystem permissions on every read.

## Demo-only conveniences explicitly NOT meant for production
- The local self-signed CA is fine for a lab; production needs a properly
  managed PKI (Vault, enterprise CA, or public CA for the external-facing
  cert at minimum).
