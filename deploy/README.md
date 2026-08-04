# deploy/ — Ansible for the FEX / TransferHUB fleet

Ansible that deploys the stack onto its **5 airgapped RHEL 9.6 VMs**, run from your laptop.

**Step 1 (this folder so far):** install and verify **Podman + `podman-compose`** on every VM, from a
pre-staged offline RPM repo. Nothing runs containers yet — that's a later step.

## The fleet

| Group | Host | IP | Notes |
|---|---|---|---|
| `apihub` | se01fz99fxa003 | 10.72.195.196 | |
| `datamover` | se01fz99fxd003 | 10.72.195.207 | HA pair … |
| `datamover` | se01fz99fxd004 | 10.72.195.208 | … F5 VIP 10.72.195.209 (later) |
| `external_frontend` | se01fz99fxf003 | 10.72.195.164 | DMZ |
| `internal_frontend` | se01fz99fxm003 | 10.72.195.200 | + PostgreSQL (later) |

Domain `int.oden2.com`. Edit `inventory/hosts.yml` if any of these change.

## Prerequisites

1. **`ansible-core`** on your laptop (the control node). No external collections are needed — the roles
   use only `ansible.builtin`.
2. **SSH via `~/.ssh/config` (jumphost).** Connection is delegated to your SSH config: each inventory
   hostname (`se01fz99fx…`) matches a `Host` block there that supplies the real IP, `User pieles`, the
   key, and the jump (`ProxyCommand ssh hpeext2 nc %h %p`). The inventory therefore does **not** set
   `ansible_host` — connecting by bare IP would bypass those blocks and lose the jump. Keep the ssh_config
   `Host` aliases in sync with `inventory/hosts.yml` if hostnames ever change.
3. **Privilege escalation.** `pieles` sudoes **directly to root** (`inventory/hosts.yml`):
   ```yaml
   all:
     vars:
       ansible_user: pieles
       ansible_become: true
       ansible_become_method: sudo
       # ansible_become_user defaults to root
   ```
   If a particular VM needs escalation to a named admin account instead, override
   `ansible_become_user` for that host/group.
4. **Password auth → `sshpass` + a secrets file.** `pieles` logs in by password, so install the helper
   once (`brew install sshpass`). Then either pass `-k` (SSH password) / `-K` (sudo password) on each run,
   or — nicer — copy the secrets template and fill it in so no prompts are needed:
   ```bash
   cp inventory/group_vars/all/secrets.yml.example inventory/group_vars/all/secrets.yml
   # then edit secrets.yml: ansible_password + ansible_become_password
   ```
   `secrets.yml` is **gitignored** (see `.gitignore`); optionally `ansible-vault encrypt` it. Note the
   sudo password is usually **different** from the SSH login password — set both. `ansible.cfg` forces
   the target hop to password-only (`PubkeyAuthentication=no`) so forwarded keys don't trip "Too many
   authentication failures"; the `hpeext2` jump is unaffected (keeps its key + ControlMaster), so make
   sure that jump connection is alive before you run.
5. **Build the offline bundle** with the Vagrant collector in `deploy/collector/` (see its README).
   `playbooks/stage.yml` then pushes it to `/opt/fex-install/{images,rpms}` on every host (rsync over
   the jump — only changed files transfer), so you don't hand-copy anything:
   ```
   /opt/fex-install/
   ├── rpms/      # the createrepo_c repo (must contain repodata/repomd.xml)
   └── images/    # the 17 image tarballs
   ```
   The path is configurable via `fex_install_dir` (`inventory/group_vars/all/main.yml`). `stage.yml`
   needs `sshpass` on your Mac (`brew install sshpass`) and rsync (built in).

## Run it

From **this `deploy/` directory** (so `ansible.cfg` is picked up). With `secrets.yml` filled in, no
`-k`/`-K` needed (add them only if you skipped the secrets file; add `--ask-vault-pass` if you encrypted it):

```bash
# 1. Confirm the jump + SSH + sudo reach all 5 VMs
ansible all -m command -a 'id' -b

# 2. Push the offline bundle (images + rpms) to /opt/fex-install on each host
ansible-playbook playbooks/stage.yml

# 3. Install + verify Podman and podman-compose (from the staged rpms)
ansible-playbook playbooks/bootstrap.yml

# 4. Load the container images into Podman (from the staged images)
ansible-playbook playbooks/images.yml

# Handy variants
ansible-playbook playbooks/bootstrap.yml --limit datamover   # one group
ansible-playbook playbooks/bootstrap.yml --check             # dry run (dnf may under-report offline)
```

`bootstrap.yml` ends with `podman version …` / `podman-compose version …` per host; `images.yml` ends
with "N expected images present". Both roles are idempotent — a second run reports `changed=0`.

## Layout

```
deploy/
├── ansible.cfg                     # inventory path, python interp, become defaults
├── inventory/
│   ├── hosts.yml                   # the 5 VMs, grouped by role
│   └── group_vars/all/
│       ├── main.yml                # fex_install_dir, domain (committed)
│       ├── secrets.yml             # ansible_password + ansible_become_password (GITIGNORED)
│       └── secrets.yml.example     # template to copy → secrets.yml
├── playbooks/
│   ├── bootstrap.yml               # hosts: all; roles: [podman]
│   └── images.yml                  # hosts: all; roles: [images]
└── roles/
    ├── podman/                     # install + verify podman/podman-compose from the file:// repo
    │   ├── defaults/main.yml
    │   ├── tasks/main.yml
    │   └── templates/fex-airgap.repo.j2
    └── images/                     # podman load the pre-staged image tarballs, verify the set
        ├── defaults/main.yml
        └── tasks/main.yml
```

The `podman` role writes a `file://` dnf repo pointing at the pre-staged `rpms/`, installs
`podman podman-compose git` from that repo only (`--disablerepo='*' --enablerepo=fex-airgap`), then
verifies both binaries run.

The `images` role `podman load`s every tarball from
the pre-staged `images/` dir (skipping the load when all images are already present) and verifies the
full expected set — the 11 `localhost/fex/*:{{ fex_image_tag }}` app images plus the 6 runtime images.

## Notes

- **Root via sudo.** Step 1 runs `dnf install` and writes under `/etc/yum.repos.d` — both need UID 0.
  `pieles` sudoes directly to root, so this is satisfied. Confirm with `ansible all -m command -a 'id' -b`
  (the `id` line should show `uid=0(root)`).
- **Rootful.** The stack must eventually run under rootful Podman (`storage-broker` setuid, `sftp-gateway`
  chroot, `cap_add`). Not exercised in step 1, but keep it in mind — don't wire this to rootless.
- **Point-release drift.** The vendored RPMs are Rocky `.el9_8` builds. The role only asserts *major* 9;
  `dnf` resolves solely against the closed offline repo. Watch the first run for any dependency gaps if
  the targets are pinned strictly to RHEL 9.6.
- **Not yet done** (later roles in this folder): image load (`podman load` from `/opt/fex-install/images`),
  Ansible-managed `/etc/hosts`, `.env`/secrets, the per-VM compose split + `podman-compose up`, and
  F5 / Patroni / firewalld / SELinux policy.
