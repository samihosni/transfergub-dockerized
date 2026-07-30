# TransferHUB Shares — User Flow & Feature Guide

> **Version 1.1 · Last updated 2026-07-26 · Status: draft · Maintainer: TransferHUB team**
>
> This guide walks through the **Shares** experience end to end — starting with an **architecture
> overview** (every container, the four VMs, and which pieces are dev-only stand-ins), then how an
> internal curator creates and manages a share, every authentication option, and how an external
> recipient mounts, downloads, or uploads to it. Screenshots are from the dockerized demo stack and
> reflect the current redesigned UI (v1.1: summary tiles on the Shares page, live ACL verdicts and a
> two-column authentication panel in the share editor, tabbed Connect instructions, and a breadcrumb
> share browser).

### Glossary

| Term | Meaning |
|---|---|
| **VCC** | The internal **curator / approver** role (`VCC_USER`). Creates, manages, publishes, and reviews shares — and is the **only** role that can invoke the audited ACL override (§5.1). |
| **ZA** | The internal role `ZA_USER` (za-access group). Manages shares in the shared team view, but **cannot** override the pre-check. |
| **3P** | A **third-party** external partner recipient (`3P_USER`). Browses and downloads shares served **setuid as themselves**, and can submit change-requests — but cannot create or edit shares. |
| **Organisation** | A named, flat bundle of partner directory groups (`grp-3pp-*`), managed VCC-only from the Organisations menu. Shares target organisations, not raw groups; editing an org's groups dynamically re-ACLs every share that targets it (§3.4). |
| **Amt-02** | The core security invariant: **never grant or widen** a recipient's access to user data — only *enforce* their existing filesystem ACL (via setuid). The sole sanctioned exception is the audited VCC override (§5.1). |
| **setuid serve** | The `storage-broker` forks and drops to the **caller's own uid/gid** before touching the filesystem, so the kernel enforces that user's POSIX/NFS ACL on every read. The design's foundation. |
| **dm_token** | The random datamover token minted when a share is published — the discovery/routing handle a recipient resolves. Grants nothing by itself: recipiency is always re-checked and the read is served setuid. |
| **Nexus DA** | The corporate **SSO / identity** platform (OIDC + AD/LDAP). In the demo, stood in for by Keycloak + OpenLDAP. |
| **StarFish** | The enterprise **storage catalog** (advisory Lustre listings). In the demo, `starfish-mock`; never an enforcement point. |

---

## Contents

- [Architecture overview](#architecture-overview) — every container, the four VMs, and which pieces are dev-only stand-ins
- [1. What a Share is](#1-what-a-share-is)
- [2. Internal — the Shares page](#2-internal--the-shares-page)
- [3. Internal — creating a share](#3-internal--creating-a-share)
- [4. Authentication options (reference)](#4-authentication-options-reference)
- [5. Internal — managing a share](#5-internal--managing-a-share)
- [6. Internal — publishing](#6-internal--publishing)
- [7. External — receiving a share](#7-external--receiving-a-share)
- [8. Read-write shares & gated uploads](#8-read-write-shares--gated-uploads)
- [9. Requesting changes (3rd-party)](#9-requesting-changes-3rd-party)
- [10. Security model](#10-security-model)
- [11. Production & high availability (F5)](#11-production--high-availability-f5)

---

## Architecture overview

TransferHUB is not one monolith — it's a small set of cooperating services split across **isolation
tiers**, so that the process which *decides* access (the application) is separate from the one that
*touches user data* (the storage daemon), which is separate again from where credentials are checked
(the directory). This section maps the whole thing out: what each piece does, how the production **VMs**
line up, and — because every screenshot in this guide comes from the dockerized demo — which containers
are **real product components** and which are **dev-only stand-ins** for enterprise systems that live
outside TransferHUB.

![TransferHUB deployment architecture](img/architecture.png)

> *The diagram above is the whole stack at a glance; the tables and notes that follow spell out the same
> information in detail. (Editable source: [`img/architecture.svg`](img/architecture.svg).)*

### Production topology — the four VMs

In a real deployment the product is delivered as **four VMs**. The `VM*/` directories in the repo hold
each one's application source:

| VM | Runs | Responsibility |
|---|---|---|
| **VM1 — apihub + PostgreSQL** | the FastAPI application + its database | **Control plane.** All server-side logic: OIDC login, roles, shares, links, recipients, the upload-approval state machine, and the immutable audit log. Postgres holds shares/links/uploads/audit/app-passwords — never user file data. |
| **VM2 — datamover** | nginx TLS front + the storage daemons | **Data plane.** Moves the actual bytes: browse, download, archive, mount, and upload. This is where the **setuid storage-broker** and the **WebDAV auth broker** run, on an isolated internal network. |
| **VM3 — external frontend** | nginx (static SPA + reverse proxy) | The **partner / 3P portal** (`https://…:9444` in the demo). |
| **VM4 — internal frontend** | nginx (static SPA + reverse proxy) | The **VCC / ZA curator portal** (`https://…:9443`). |

### The dockerized demo, container by container

The demo stack (`docker/docker-compose.yml`) runs **one container per process** on a single host. Each
image `COPY`s its source straight from the `VM*/` trees, so there's exactly one copy of every source
file. Alongside the real components it adds a handful of **stand-ins** for systems TransferHUB integrates
with but does not ship.

**Application & control plane** *(maps to VM1)*

| Container | Role | Stand-in? |
|---|---|---|
| `apihub` | The FastAPI application — auth, shares, links, recipients, upload gating, audit. Its app port is **never published**; it's only reachable through a frontend, which is what makes the `X-Source` portal header trustworthy. | Real |
| `apihub-nginx` | TLS terminator directly in front of `apihub`. | Real |
| `postgres` | Control-plane database (shares, links, uploads, audit, app-password hashes). | Real |

**Data plane & storage access** *(maps to VM2; on the isolated internal network)*

| Container | Role | Stand-in? |
|---|---|---|
| `datamover-nginx` | TLS front for **all** download / upload / mount traffic. Runs the `auth_request` checks and routes each request to the right daemon. | Real |
| `storage-broker` | The **setuid storage daemon**: browse, read, archive, `du`, **and** the gated-upload quarantine → scan → promote steps. Every user-facing operation drops to the caller's uid/gid so the **kernel enforces POSIX/NFS ACLs**. Runs as root, on the internal plane only. | Real |
| `webdav-auth` | SSSD-joined broker that authenticates HTTP Basic for **native mounts and CLI** (which can't do OAuth2) against the directory, then checks share recipiency with `apihub`. | Real |
| `sftp-gateway` | Hardened, SSSD-joined **`sshd`** for **SFTP / SCP / rsync** pulls (§7.3). Authenticates the directory password via `pam_sss` and runs the session **as the recipient** (kernel ACL enforced — Amt-02); each partner is chrooted into a per-user "My Shares" landing. Download-only. Its only exposed port is SSH (an F5 SSH VIP in prod). | Real |
| `upload-server` | The datamover's original upload daemon (writes into user homes). | Real |
| `clamav` | AV/EDR engine. The storage-broker streams each quarantined upload to it (INSTREAM, port 3310) for a clean/infected verdict. | Real engine *(prod substitutes the enterprise EDR — **Trend Micro**)* |

**Frontends**

| Container | Role | Stand-in? |
|---|---|---|
| `frontend-internal` | The VCC/ZA portal (nginx: static SPA + reverse proxy). | Real *(VM4)* |
| `frontend-external` | The partner/3P portal. | Real *(VM3)* |

**Identity provider — dev-only stand-in for Nexus DA**

| Container | Role | Stand-in? |
|---|---|---|
| `keycloak` | The OIDC broker the browsers actually sign in against. In production this is the corporate **Nexus DA** SSO. | **Dev-only** |
| `openldap` | The directory Keycloak federates — users and groups (including the partner `grp-3pp-*` groups). In production this is corporate **Active Directory**. | **Dev-only** |
| `config-render` | One-shot: renders the Keycloak realm import from templates, then exits. | **Dev-only** |

**Storage & catalog — dev-only stand-ins**

| Container | Role | Stand-in? |
|---|---|---|
| `starfish-mock` | Offline stand-in for the **StarFish** catalog REST API. It provides *advisory* Lustre listings only — the storage-broker remains the real read/enforcement point. | **Dev-only** |
| `lustre-seed` | One-shot: seeds the Lustre stand-in volume (real Lustre can't be mounted inside a container), then exits. | **Dev-only** |
| `nfs-seed` | One-shot: seeds the NetApp `/home` (per-user `0700`) and `/shared` stand-ins, then exits. | **Dev-only** |

**Observability**

| Container | Role | Stand-in? |
|---|---|---|
| `prometheus` | Scrapes `apihub` metrics. | Real *(prod may use enterprise monitoring)* |
| `grafana` | Dashboards over Prometheus. | Real *(same caveat)* |

### Isolation planes (Docker networks)

The separation above is enforced with four networks, not just convention:

- **`fexnet`** — the **data plane**. Browser-facing services, `apihub`, the frontends, and the datamover
  front sit here.
- **`fexinternal`** — the **isolated internal plane** (`internal: true`, no egress). The header-trusting
  daemons — `storage-broker`, `upload-server`, `webdav-auth`, `clamav` — live here and are reachable **only**
  through `datamover-nginx`. `apihub` joins it to call them. This isolation is exactly what makes it safe
  for those daemons to trust headers like `X-User` / `X-Broker-Secret`: nothing off this plane can reach
  them.
- **`fexauth`** — the **IdP plane**: `keycloak` + `openldap`. `apihub` (OIDC) and `webdav-auth` (StartTLS
  bind) join it.
- **`fexmetrics`** — the **observability plane**: `prometheus` ↔ `grafana`, off the data plane.

### How the tiers cooperate — two request paths

The same topology underlies both directions of the Shares feature:

**Downloading a share** (read-only path):

```
browser → frontend (VM3/VM4) → apihub (authorize: recipient? mint a scoped token)
        → datamover-nginx → storage-broker  ── setuid to the recipient → kernel checks the ACL → bytes
```

**A gated upload** (read-write path, §8):

```
portal / WebDAV mount / CLI
   │           │ (mount + CLI first pass through webdav-auth → directory + recipiency check)
   ▼           ▼
datamover-nginx → apihub /internal/upload → storage-broker (quarantine, off any share)
                                                 └─→ clamav scan → pending
   … internal reviewer approves … → storage-broker promotes into the share (add-only, setuid ACL)
```

### Real vs. stand-in, in one line

Everything that *is* TransferHUB is real in the demo — the application, the datamover, both portals, the
setuid storage-broker, the WebDAV broker, and the AV scan all run exactly as they would in production. Only the
**surrounding enterprise systems** are stubbed: `keycloak`+`openldap` stand in for Nexus DA / AD,
`starfish-mock` for StarFish, and the seed jobs for Lustre + NetApp storage. That's what lets the entire
flow — real OIDC login, real kernel-enforced ACLs, real antivirus — run offline on one laptop.

---

## 1. What a Share is

A **Share** is a *curated collection of files and folders* that an internal user (a VCC or ZA
curator) assembles and hands to external partners. Under the hood it is a directory of **hardlinks**
on a single Lustre volume — so adding a 60 GB file to a share copies **nothing**; it just points at
the original bytes.

Three principles hold throughout:

- **Zero-copy** — files are hardlinked in, never duplicated. A share keeps working even if the
  original is later moved (same volume).
- **The kernel decides, always** — every browse, download, and mount is served **setuid as the
  recipient**, so the filesystem enforces that user's own POSIX/NFS ACL. TransferHUB *enforces*
  access; it does not grant or widen it — with one deliberate, VCC-only, audited exception (the
  override in §5.1).
- **Recipient-bound** — a share is only ever visible to the **organisations** (partner-group bundles,
  §3.4) it targets, and only while it is *published* within a time window.

A share can be reached three ways, each independently configurable:

| Channel | Who uses it | Authentication |
|---|---|---|
| **Browser portal** | People clicking around the web UI | Always single sign-on (OAuth2). Not configurable. |
| **WebDAV mount** | Finder / Windows Explorer / rclone | Per-share (see §4) — native mounts can't do SSO. |
| **HTTPS direct download** | Scripts / CLI (`curl`, `wget`) | Per-share (see §4), independent of WebDAV. |
| **SFTP / SCP / rsync** | `sftp` / `scp` / `rsync` (automation) | Per-share, directory password over SSH (§7.3). Download-only. |

**Read-only by default; optionally read-write.** Most shares are one-directional — the curator publishes,
recipients download. But a share can also be made **read-write**, letting recipients *contribute files
back*. Partner uploads are untrusted, so they never land directly: every one passes a gate
(**quarantine → antivirus scan → internal approval**) before it joins the share, and even then a
recipient can only **add** files — never modify or delete curated content. The whole upload story is
covered in §8; the rest of this guide (§2–§7) describes the default read-only flow.

> **Single sign-on is browser-only.** OAuth2 needs an interactive browser redirect, so **SSO is
> available only through the web portal** — command-line tools (`curl`, `wget`, rclone) and native
> WebDAV mounts cannot use it. That is exactly why the WebDAV and HTTPS channels have their own
> per-share authentication (a directory password or a TransferHUB app-password, see §4): it is the
> way a non-browser client proves who it is.

> **Under the hood.** A share is a directory `<volume>/txhub_shares/<slug>` created by the
> **`storage-broker`** as root at mode `0711`. Its **parent** `txhub_shares` is also `0711` (traverse,
> not list) — and *that* is what prevents **enumeration**: you can reach a share whose slug you already
> hold, but you cannot list the parent to discover others. Reachability into any given share is then
> entirely per-share ACL. Files are hardlinked in (`link(2)`), never copied, which is why a 60 GB add
> is instant and costs no space. The share's metadata row lives in **`postgres`** (`txhub_shares`:
> recipients, volume, per-channel auth modes, read-only/read-write). The three access channels are three
> route families on **`datamover-nginx`**: the browser portal proxies `/api/share/{token}/…` through
> `apihub` to the `storage-broker`; native mounts use `/dav/{token}/…`; CLI uses `/share-file` +
> `/share-archive`. No tier ever holds a second copy of the bytes — a share is pure pointers guarded by ACLs.

---

## 2. Internal — the Shares page

![Shares list](img/01-shares-list.png)

Across the top sit three **summary tiles** that surface what needs attention before the list itself —
**shares expiring within 48h** (click to filter the list to just those), **share requests waiting**,
and **uploads awaiting approval** (each jumps to the relevant queue). Below them is the searchable,
filterable, partner-grouped list.

The **Shares** page is a **team view**: every internal curator sees *all* shares, not just their
own. Each row shows:

- **Name** — with the on-disk folder path (e.g. `/fz21/txhub_shares/seed-denso-b`) and, beneath it,
  the **authentication mode** for both channels, e.g. `🔒 WebDAV: Directory auth · 🌐 HTTPS: off`.
- **Recipients** — the people (`👤`) and partner groups (`👥`) the share targets.
- **Status** — either **● Published** with a countdown (`⏳ expires in 2d`) or **○ Draft**. A share
  is invisible to recipients until it is published, and it automatically returns to Draft when its
  visibility window lapses (see §6).
- **Created** / **Created by** — any teammate can manage any share; the creator is recorded for
  accountability.
- **Actions** —
  - **Manage** — open the edit modal (files, recipients, authentication).
  - **Publish / Re-publish** — *only shown while the share is unpublished.* A published share has no
    publish button (it's already live); once its window lapses the button returns, labelled
    **Re-publish** if it was ever published before, or **Publish** if never.
  - **⛔ Unpublish** — *only shown while the share is published.* Pulls the share back to Draft
    immediately, cutting off recipient access without removing anything — the reversible complement of
    Publish (see §6).
  - **Delete** — **irreversibly** reaps the hardlink directory (the tree is unlinked and gone — this is
    not a soft delete); source files are untouched. Guarded by a confirmation, and — like every share
    action — **any** VCC/ZA can delete **any** share in the team view. Use **Unpublish** if you only
    want to pause access.

> **Under the hood.** The list is **`apihub`** `GET /api/shares`, role-gated to `VCC_USER` / `ZA_USER` —
> a deliberate **team view** across all curators (no per-owner filter), so any VCC can cover for another.
> Each row is a `txhub_shares` row joined to its active `links`; the published-link count drives ●
> Published vs ○ Draft and the expiry countdown. The auth-mode text and the ⚠️ portal-only flag are
> derived **client-side** from the row's `webdav_auth_mode` / `https_auth_mode` fields — no extra call.
> **Delete** calls the **`storage-broker`** `/txhub/reap` (which unlinks the hardlink tree — the source
> inodes survive via their own names) and marks the `postgres` row `deleted`; any live `links` are
> revoked in the same step, so the share vanishes from recipients immediately. That `deleted` status is a
> **tombstone for the audit trail, not a recycle bin** — the hardlink tree is physically unlinked, so a
> delete **cannot be undone** (to bring a share back you create a new one).

---

## 3. Internal — creating a share

Click **+ New share**. The modal is tabbed to stay compact: **Recipients** and **Authentication**,
with the share name and location always visible at the top.

### 3.1 Recipients tab

![New share — recipients](img/02-newshare-recipients.png)

- **Share name** — a human label (e.g. *Q3 results for Acme*). A readable folder slug is derived from
  it (`/fz21/txhub_shares/q3-results-for-acme`).
- **Location** — the Lustre volume the share lives on. A share lives on **one** volume; every file
  added to it must come from that same volume (hardlinks can't cross filesystems).
- **Recipients** — a searchable multi-select of **Organisations** (see §3.4). Each row shows the org's
  name and the partner groups it bundles as chips; tick one or more (at least one is required). A share
  never targets raw users or groups directly — only organisations. The directory groups an org bundles
  are what actually get ACL'd on the share, resolved server-side from the org at create time (and kept
  in sync afterwards — see §3.3).

> **Why organisations, not raw groups?** Curators think in terms of *partners*, not the underlying AD
> group CNs. An organisation names a partner (or a set of partner groups) once; every share then targets
> that stable name. Because resolution is **dynamic**, changing who a partner is — adding or removing a
> `grp-3pp-*` group on the org — updates every share that targets it, in one place, with the same Amt-02
> read-check applied (§3.4).

### 3.2 Settings tab

![New share — authentication](img/03-newshare-auth.png)

The Settings tab groups everything about *how the share behaves* — its **connections** and whether it
accepts **uploads**. The three connections sit side by side as a **row of radio-card columns** (full
option reference in §4); each option spells out its consequence in a line beneath the label, so you
don't have to know the auth model in advance:

- **WebDAV (mount)** — how a recipient proves who they are when mounting the share in
  Finder/Explorer/rclone.
- **HTTPS download (CLI)** — how a recipient authenticates a script/CLI download. Defaults
  to **Off** (browser-portal download only).
- **SFTP / SCP / rsync** — SSH-based pull for automation (§7.3). Defaults to **Off**; **Directory
  sign-in** turns it on. Download-only.

The three are set independently. In every mode the **login is always the recipient's directory
username** — only the *password* differs. The browser portal always uses single sign-on regardless of
these settings.

> **TransferHUB app-passwords are optional.** The *TransferHUB authentication (shared / per user)*
> options on the WebDAV and HTTPS channels are gated by a deployment flag
> (`FEX_APP_PASSWORDS_ENABLED`, like the request/approval flow). When a deployment turns it off, those
> cards simply don't appear and the API refuses them — leaving **Directory sign-in** as the only
> credential. SFTP is directory-password only regardless.

**Every WebDAV (mount) option:**

![WebDAV authentication options](img/03b-webdav-options.png)

- **Directory authentication** — the recipient mounts with their AD/LDAP password (the default).
- **TransferHUB authentication (shared)** — one secret for the whole share; every recipient can reveal it in their own Connect dialog, and only a curator rotates it.
- **TransferHUB authentication (per user)** — each recipient generates their own personal secret.
- **Off** — WebDAV mounting is disabled for this share.

**Every HTTPS download option:**

![HTTPS download authentication options](img/03c-https-options.png)

- **Off** — the default; direct/CLI download is disabled and only the browser portal works.
- **Directory authentication** — `curl -u user:<directory-password> …`.
- **TransferHUB authentication (shared)** — `curl -u user:<shared-secret> …`.
- **TransferHUB authentication (per user)** — `curl -u user:<personal-secret> …`.

See §4 for how each option is verified and how the shared / per-user secrets work across channels.

**Uploads (read-only vs read-write).** The same tab carries an **Uploads** control that decides whether
recipients may only download (the default, **Read-only**) or may also **contribute files back**
(**Read-write**):

![Uploads control — making a share read-write](img/22-newshare-uploads.png)

Leave it **Read-only** for a normal one-directional share. Choosing **Read-write** turns on the gated
upload pipeline described in full in §8. It can also be flipped later from the same control in the
edit modal (§5.3).

### 3.3 Shared secret

If you choose **TransferHUB authentication (shared)** on either channel, a single random secret is
generated for the whole share and shown to you on creation:

![The shared secret, shown on creation](img/04-secret-reveal.png)

You can hand it to recipients directly, but you don't have to keep your own copy: the secret is
**stored encrypted**, so **each recipient can reveal it themselves** from the share's **Connect** dialog
in their own portal, at any time (§7.2). Everyone signs in with **their own directory username** plus
**this one shared password**. Only an internal curator can **rotate** it (Settings tab, §5.3) —
recipients get read-only visibility, never a reset — and rotating it invalidates the previous one.

> **Under the hood.** *Create share* is **`apihub`** `POST /action/share/new`: it validates name/volume,
> asks the **`storage-broker`** to `mkdir` the share dir (root, `0711`) and `setfacl` browse (r-x) for the
> creator plus the derived recipient groups, then inserts the `txhub_shares` row in **`postgres`**. The
> recipients picker is **`apihub`** `GET /api/orgs`; the **organisation editor's** group picker is
> `GET /api/principals`, which the **`storage-broker`** answers by enumerating NSS/SSSD
> (`getpwall`/`getgrall` — resolved the same way the setuid serve resolves groups, so it can't lie).
> A shared secret is minted by `apihub`
> and stored **pbkdf2-hashed** (for verification) *and* **Fernet-encrypted** (key derived from
> `SESSION_SECRET`); the encrypted copy is what lets **both** per-user and shared secrets be revealed
> again to their owners. A recipient reads the shared secret via `GET /action/share/{id}/shared-webdav-password`
> (recipient-gated, read-only); rotation stays on the curator-only `POST /action/share/{id}/webdav-secret`.

### 3.4 Organisations — managing partner bundles

Shares target **organisations**, not raw directory groups. An organisation is a named, flat bundle of
partner AD groups (`grp-3pp-*`) — e.g. *Thales* → `grp-3pp-thales`, or *Automotive Partners* →
`grp-3pp-{bosch,continental,zf,magna,denso}`. A group may belong to **several** organisations
(multi-membership). Organisations are managed from the **Organisations** menu in the internal portal,
which is **VCC-only** (ZA curators can *see* orgs — they need them to assign on shares — but not manage
them). Each org card shows its member-group chips and how many active shares currently target it.

- **Create / edit** — name the org and pick its member groups from the same directory group picker used
  elsewhere. Editing the group set is where the model earns its keep.
- **Delete** — refused while any active share still targets the org (delete or re-point those shares first).

**Dynamic resolution (the point).** A share stores *which orgs* it targets; the actual recipient groups
ACL'd onto the share directory are **derived** from those orgs and re-materialized whenever the org
changes. So editing an organisation's groups **sweeps every active share that targets it**:

- Groups **added** to the org are granted on each targeting share's directory — but only after the same
  **Amt-02 read-check** that a normal recipient-add runs: any already-shared file the newly-added group
  can't read *at its source* is unlinked from the share (never widened). The source inode is never
  touched; only the share **directory** ACL changes.
- Groups **removed** from the org have their directory ACL entry revoked on each targeting share.
- Published links stay in sync too — their snapshot of the recipient groups is updated in the same sweep.

This means partner membership is maintained in **one place**: change *Thales* once, and every Thales
share follows, with the security invariant re-checked per file, per share.

> **Under the hood.** Orgs live in **`postgres`** (`organizations` + `organization_groups`); a share's
> `txhub_shares.recipient_orgs` is the source of truth and `recipient_groups` is the derived cache the
> setuid **`storage-broker`** and every recipiency check already read — so nothing downstream of the
> derive changes. The menu is **`apihub`** `GET /api/orgs` (gated by the `can_manage_orgs` capability on
> `/api/files`); CRUD is `POST /action/org/new`, `/action/org/{id}/groups` (which runs the sweep), and
> `/action/org/{id}/delete`. The sweep reuses the exact per-share path as the editor's *Save recipients*:
> re-derive groups → `txhub_precheck` the additions over the source ledger → drop unreadable files →
> `txhub_setacl` on the share **directory** only → update `txhub_shares` + active `links`.

---

## 4. Authentication options (reference)

The username is always the directory username. These settings only change how the **password** is
verified. All three modes end in the same place: the file is served **setuid as that user**, so the
kernel still enforces their own ACL.

### WebDAV (mount) authentication

| Option | What the recipient uses | Verified by | Notes |
|---|---|---|---|
| **Directory authentication** | Their AD/LDAP password | The directory (SSSD → StartTLS bind) | The default. True SSO-consistent; TransferHUB handles the password in flight but **never stores** it. |
| **TransferHUB authentication (shared)** | One shared secret, viewable by every recipient in their own Connect dialog | TransferHUB (hashed + encrypted) | Simple to distribute; a leak affects all recipients. Curator-rotatable (recipients can view but not reset). |
| **TransferHUB authentication (per user)** | A personal secret each recipient self-issues | TransferHUB (hashed + encrypted) | Best isolation; revoke/rotate one person without affecting others. |
| **Off** | — | — | WebDAV mounting is disabled for this share. |

### HTTPS download authentication

| Option | What the recipient uses | Notes |
|---|---|---|
| **Off** | — | *Default.* Direct HTTPS/CLI download disabled; the browser portal still works. |
| **Directory authentication** | Their AD/LDAP password | `curl -u user:<dir-pwd> …` |
| **TransferHUB authentication (shared)** | The share's shared secret | `curl -u user:<shared> …` |
| **TransferHUB authentication (per user)** | Their personal self-issued secret | `curl -u user:<personal> …` |

### Cross-channel secrets

The secrets themselves are **shared across channels**, so recipients never juggle two passwords:

- The **shared** secret is **one per share**. If both WebDAV and HTTPS are set to *shared*, the same
  secret works for both.
- The **per-user** secret is **one per recipient**. A recipient self-issues it once (see §7.2) and it
  works for whichever channels are set to *per user*.

You can mix freely — e.g. **WebDAV = Directory authentication** while **HTTPS = TransferHUB (per
user)** — and each channel enforces its own setting.

### Who manages the secrets

The two secret types differ in *who* controls them:

- **Shared secrets are curator-controlled, recipient-visible.** Only an internal **VCC / ZA curator**
  can mint or **rotate** a share's shared secret (Settings tab, §5.3). External recipients (3P
  users) can **view and copy** it from their own Connect dialog at any time (§7.2) but **cannot** rotate
  it — if it is ever compromised, a curator rotates it and the new value is immediately available to
  every recipient in their portal. (Rotating invalidates the old secret for *every* recipient at once.)
- **Per-user secrets are self-service.** Each recipient **generates and resets their own** personal
  secret from their portal (§7.2) with no curator involved. Resetting or revoking one recipient's
  secret never affects anyone else's.

### Portal-only shares (flagged)

The browser portal is always available, so a share is never truly *inaccessible*. But if you set
**both** WebDAV and HTTPS to **Off**, recipients can only use the web portal — they cannot mount the
share or pull it from the command line. Because that is easy to do by accident, TransferHUB flags it.

As soon as both channels are Off, an inline amber warning appears in the **Settings tab**:

![Portal-only warning in the Settings tab](img/14-warn-modal.png)

…and the share's row in the **Shares list** carries a matching ⚠️ flag:

![Portal-only warning flag in the Shares list](img/13-warn-list.png)

It is a heads-up, not a block — a browser-only share is a legitimate choice; the flag just makes sure
it was intentional.

> **Under the hood.** Browser SSO is OAuth2 between the portal and **`keycloak`** (prod: **Nexus DA**);
> `apihub` validates the id-token in-process and reads roles from its claims — **no direct AD/LDAP call**.
> Mount/CLI auth is the **`webdav-auth`** sidecar: `datamover-nginx` `auth_request`s it for every `/dav/`
> and `/share-*` request, and it (1) verifies the credential — *Directory* mode runs
> `pamtester → pam_sss → SSSD → AD/LDAP over StartTLS` (TransferHUB handles the password in flight but
> **never stores** it),
> while *TransferHUB* mode has `apihub` compare the presented secret to its stored hash — and (2) asks
> `apihub` whether the caller is a recipient of the token's share. On success it returns the
> `X-User` / `X-Broker-Secret` headers nginx needs to proxy to the setuid **`storage-broker`**. The shared
> and per-user secrets live in one **cross-channel** store (keyed by share, or share+user), so a single
> password serves whichever channels are set to that mode. The `X-Share-Auth-Mode` the sidecar receives
> from `apihub` is what tells it *how* to check the credential.

---

## 5. Internal — managing a share

Click **Manage** on any row. The edit modal has three tabs.

### 5.1 Files tab — building the share

![Edit share — Files tab](img/05-edit-files.png)

The Files tab is a **two-pane explorer**. The **left** pane browses the share's Lustre volume; the
**right** pane shows what's already in the share (each hardlinked entry carries a 🔗 badge, and the
pane header counts the items and total size).

**Every file on the left is pre-checked live, as each recipient, before you stage anything** — each
row carries a verdict badge: **✓ all** (green, everyone can read it), **N of M** (amber, some
recipients are blocked and would be skipped), or **✕ blocked** (red, no recipient can read it). This
is the kernel's own decision, computed per directory as you browse, so you never stage a file only to
be told afterwards it was dropped. (The full pre-check, and the override, are in §5.1's ACL section
below.)

1. On the **left**, navigate into the volume and tick the files/folders you want.
2. Press **→** to *stage* them as additions (they appear in green as “＋ to add”). To remove items,
   tick them on the **right** and press **←** (“－ to remove”).
3. Press **Apply changes** to commit — nothing is written to the share until you Apply.

Two options control *how* items are added, alongside a short caveats explainer:

![Add options and hardlink caveats](img/16-hardlink-options.png)

#### Preserve structure vs Flatten

This choice matters when you add a **folder**. Take a source folder `acme-pack/` that contains:

```
acme-pack/
├── readme.txt
├── reports/
│   └── q3-summary.txt
└── data/
    └── readings.csv
```

**Preserve structure** (the default) adds the folder as a **named subfolder that mirrors the source
layout** — `acme-pack/` appears in the share, with its subfolders intact. In the share contents you
first see the folder itself:

![Preserve — the folder is added as a named subfolder](img/19-folder-preserve-root.png)

…and opening it shows the original hierarchy is fully preserved (`reports/`, `data/`, `readme.txt`):

![Preserve — the structure is intact inside](img/20-folder-preserve-inside.png)

**Flatten** instead drops the folder's files **directly at the share root**, by basename, discarding
the intermediate folders. The same `acme-pack/` becomes a flat list at the root — no subfolders:

![Flatten — every file dropped to the share root](img/21-folder-flatten-root.png)

Use **Preserve** when the folder hierarchy is meaningful to the recipient; use **Flatten** for a
simple “bag of files”. If two flattened files collide on the same basename, the collision is
**skipped and reported** — the share never silently overwrites.

#### Link type

- **Hardlink** (the only option today) — the entry points at the *same bytes* as the original, with
  **no copy**, and keeps working even if the original is later moved or deleted (as long as it stays
  on the same Lustre volume — hardlinks can't cross filesystems).
- **Symbolic link** — planned; shown disabled. Symlinks would preserve folder permissions but break
  if the original is moved.

> **The one hardlink caveat.** A hardlink carries the file's own permissions but **not the protection
> of the folders above it**. Naively hardlinking could therefore expose a file to someone allowed to
> read its bytes but never allowed *into the folder* that holds it. The ACL pre-check below closes
> that gap.

#### The ACL pre-check (default behaviour)

Before linking anything, TransferHUB **checks that every recipient can already read each selected
file at its real source location** — opened setuid as each recipient, so it is the kernel's decision,
not ours. By default, a file a recipient can't reach is **skipped and reported**, never added. This
is what stops a hardlink from being used to smuggle access past folder permissions (Amt-02).

#### Overriding the pre-check (VCC-only, audited)

The pre-check is a *safety default*, **not an absolute wall** — a curator can deliberately override
it. When some staged files aren't readable by every recipient, Apply surfaces a choice:

![The audited override dialog](img/17-acl-override-dialog.png)

- **Cancel** — abandon the change.
- **Add readable only** — link just the files everyone can already read; skip the rest (the safe
  default).
- **⚠ Share anyway (grants access)** — **override** the pre-check and link the blocked files too.

Overriding is a deliberate act with real consequences, so it is tightly constrained:

- It **actually grants those recipients access they did not previously have** — by hardlinking the file
  into the share directory (whose ACL grants the recipients traverse), it gives them a *reachable path*
  to a file that was blocked only by the **permissions of the folders above it** at its original
  location. It never sets an ACL on the file itself (that would mutate the shared source inode), so the
  grant works precisely when the block was **directory / traversal** permissions — the common case the
  pre-check flags (a file behind a private folder). If a file is instead blocked by its **own inode**
  (its mode, or a deny ACL on the file itself), re-parenting cannot help and the override will link it,
  flag it ⚠ granted, but the recipient still won't be able to read it. This is the *one sanctioned
  exception* to the otherwise-absolute "enforce, never grant" rule, which is exactly why it is gated.
- It is **VCC-only** — a ZA user cannot override (the endpoint returns 403).
- Every overridden file is **flagged** in the share contents with a red **⚠ granted** badge, so it is
  always visible that access was *granted* rather than pre-existing:

![The "granted" flag on an overridden file](img/18-granted-flag.png)

- The override is **recorded in the immutable audit log** (a `share.add` event carrying the `forced`
  flag, the exact list of granted paths, and who did it).

So the default remains *never widen access*; the override is an **audited, VCC-only, clearly-flagged
escape hatch** for the cases where a curator genuinely must hand a partner a file they couldn't
otherwise reach.

### 5.2 Recipients tab

![Edit share — recipients](img/06-edit-recipients.png)

Add or remove people and groups after creation. Removing a recipient revokes their access on the
share directory. **Adding** a recipient re-runs the ACL pre-check against every already-linked file's
*original* location — anything the new recipient can't read is dropped and reported, so widening the
audience can never leak a file.

The same **group-membership preview** from §3.1 applies here, which makes an existing share's audience
easy to read at a glance. In the shot above the share targets one person and one group: **People →
Selected** shows *"1 + 1 via groups"* — `amayer` added directly (removable), and `3puser` pulled in
**via `grp-3pp-thales`** (grayed, unselectable), so it's obvious who is included directly versus through
a group.

> **Recipient changes need a re-publish to take effect; file changes don't.** On a **published** share,
> the *live audience* is the recipient snapshot taken at publish time. Adding a recipient here updates
> the share's audience and its directory ACL immediately, but the new recipient **does not see the share
> — and cannot resolve its link — until you Re-publish** (§6), which refreshes that snapshot. **Files**
> are different: they're served from the live share directory, so files you add or remove show up for
> existing recipients **right away**. So the rule is: *add files → live; add recipients → staged until
> Re-publish.* (**Removing** a recipient is the reverse: their directory ACL is revoked **at once**, so
> the kernel denies their reads immediately — but the share lingers in their portal list until the next
> Re-publish lapses the old link's snapshot.)

Saving recipients on a **published** share makes this explicit — an inline warning names how many
newly-added recipients aren't live yet, with a one-click **Re-publish now**:

![Adding a recipient to a published share warns it isn't live until Re-publish](img/06b-recip-republish-warning.png)

### 5.3 Settings tab

![Edit share — authentication](img/07-edit-auth.png)

The tab shows the two channels **side by side** — WebDAV (mount) and HTTPS download (CLI), each a
column of radio cards — and you press **Save authentication** to apply. When either channel is set to
**TransferHUB (shared)**, a panel appears badged **READABLE BY EVERY RECIPIENT** with a **🔁 Rotate
shared secret** action (rotating issues a new one and invalidates the old); the note there reminds you
that anyone the directory later adds to a recipient group can reveal the shared secret, and points to
*per-recipient* mode when that matters. Setting **both** channels to **Off** raises the amber
*portal-only* notice in place. Switching everything away from *shared* clears the stored secret; away
from *per user* drops the per-recipient secrets.

The **Uploads** control at the bottom flips the share between **Read-only** and **Read-write** at any
time — the same setting offered at creation (§3.2). Turning a live share read-write immediately opens
it to gated uploads (§8); turning it back read-only stops accepting new ones. It saves together with
the authentication modes.

> **Under the hood.** Every content change is a **`storage-broker`** call, all executed as root:
> `/txhub/precheck` opens each staged source **setuid as each recipient** to test readability — this *is*
> the Amt-02 gate, and it's the kernel's verdict, not ours. `/txhub/add` hardlinks the readable ones and
> `setfacl`s the recipients onto the share's **directories only** (never the hardlinked files — touching a
> file's ACL would mutate the *source* inode's ACL, which the design forbids). `/txhub/remove` unlinks
> entries (the source survives via its own name); `/txhub/setacl` re-writes the directory ACLs when the
> audience changes. A ledger — `txhub_share_files` in **`postgres`** — records each hardlink's origin, so
> *adding* a recipient can re-run the pre-check against the real source paths and drop anything they can't
> read. If a recorded source has since **moved or been deleted** (the hardlink still serves its original
> inode), that entry can't be re-verified and is **kept, not dropped** — the setuid **kernel** check at
> serve time is the backstop, so an un-re-verifiable entry still can't hand over bytes the recipient can't
> read. The **override** sends `force=true`: `apihub` (VCC-only; ZA gets 403) has the broker hardlink the
> blocked files in anyway and grant the recipients **traverse** on the share dir — a *reachable path* to a
> file blocked only by folder permissions (it never touches the file's own inode ACL). This is the single
> sanctioned "grant", flagged **⚠ granted** in the listing and written to the **immutable audit log**.

---

## 6. Internal — publishing

A share is a **Draft** until you publish it — publishing mints a **time-boxed discovery link** that
makes the share appear in recipients' portals.

![Publish dialog](img/08-publish.png)

- **Visible for (hours)** — the lifetime of this publish window (default 168h / 7 days).
- When the window lapses, the share automatically drops back to **Draft** and disappears from
  recipients' "My Shares". Someone must consciously **Re-publish** to re-open it — so visibility
  is always the result of a recent, deliberate action, never an open-ended grant.
- Re-publishing also refreshes the recipient snapshot, so a recipient added after the last publish
  becomes visible on the next one.

### Unpublishing — pull a share back early

You don't have to wait for the window to lapse. A published share shows an **⛔ Unpublish** action (on
its row and inside **Manage**) that ends the publish window **immediately**: the share vanishes from every
recipient's "Shared with me", in-flight WebDAV mounts stop authorizing, and download/archive links stop
resolving — all at once, because every one of those paths checks that the publish link is still active.

Unpublish is deliberately **not** Delete. The share, its recipients, and its hardlinked contents are all
kept exactly as they were; the share simply returns to **Draft**, ready to **Re-publish** whenever you
want. Use Unpublish to *pause* access (a mistaken publish, a recipient change you want to stage, an
investigation); use Delete only when you want the share and its hardlinks gone for good.

> **Under the hood.** Publish is **`apihub`** `POST /action/share/{id}/send`: it inserts a `links` row —
> a random **`dm_token`**, the recipient snapshot, and `expires_at = now + TTL` — and that token is the
> discovery handle recipients resolve. **Unpublish** is `POST /action/share/{id}/unpublish`: it flips
> that share's active `links` to `status='revoked'` (stamping `revoked_by`/`revoked_at`) but leaves
> `txhub_shares.status='active'` and never reaps hardlinks — which is exactly why it's reversible. Access
> cuts off the instant the link flips because **every** recipient path gates on `links.status='active'`:
> the "Shared with me" listing, HTTPS download/archive, and both WebDAV authorizers. **Expiry is exact,
> not on a timer:** every one of those paths also compares `expires_at > now()` *live*, so a share stops
> serving the moment its window lapses — there is no tail. A background **reaper** in `apihub` (interval
> `FEX_TXHUB_REAP_INTERVAL_S`, ~300 s in prod) only tidies the `status` column afterward (flipping lapsed
> links `active → expired` for display/cleanup); it is **not** in the access path. The token by itself
> grants nothing: every subsequent access still re-checks recipiency in `apihub` and is served **setuid**
> by the `storage-broker`.

---

## 7. External — receiving a share

Recipients sign in to the partner portal with single sign-on and open **My Shares**.

### 7.1 My Shares

![My Shares](img/09-shared-with-me.png)

**My Shares** is a small file explorer of everything shared with the recipient. Each entry is a
**folder** — its name, and underneath it the **Lustre volume and share folder** it lives in
(`📁 fz21 · acme-partner-drop-box`), who shared it, how (directly or via a group), and when it expires.
A read-write share is flagged **⬆ Read-write — you can upload**.

Each row also shows **how to authenticate outside the browser**, per channel — e.g.
*🔒 Mount: your directory password · 🌐 CLI: your directory password* — so a recipient knows which
credential to use before they even open Connect. It reads *a shared TransferHUB password* or *your
TransferHUB password* when the share uses app-passwords (§4), or *Browser-only* when mounts and CLI are
both disabled.

- **Click a share** to open it — the scoped browser opens (§7.3). Rows highlight on hover; there is no
  separate "Browse" button, just click the folder.
- **🔌 Connect** — mount the share as a drive or pull it from the command line (§7.2). Connect only
  appears when the share enables WebDAV and/or HTTPS; a browser-only share is open-in-browser only.

### 7.2 Connect — mount as a drive or pull from the CLI

![Connect helper](img/10-connect.png)

Native mounts and scripts can't use single sign-on, so **Connect** spells out exactly how to reach the
share outside the browser — the login is always the recipient's directory username. It adapts to the
share's settings:

- **Mount as a drive (WebDAV)** — the address to mount (with a copy button), then **tabbed**
  step-by-step instructions — **macOS · Finder** (*Go → Connect to Server*, ⌘K), **Windows · Explorer**
  (*Map network drive*), and a ready-made **`rclone mount`** command — so only the client you're using
  is on screen at once. Shown only if WebDAV is enabled.
- **Download from the command line** — copyable `curl` commands to pull the **whole share as a zip** or
  **a single file**. Shown only if HTTPS is enabled.
- **SFTP · SCP · rsync** — copyable `sftp` / `rsync` / `scp` commands (with the share's folder name
  pre-filled). Shown only if SSH access is enabled (§7.3).
- **Credential guidance** — each section says which password to use (the directory password, the shared
  secret, or a personal secret).

The credential lines **adapt to the share's authentication** (§4). The example above uses **Directory
authentication** ("your usual directory / AD/LDAP password"). With a **shared TransferHUB password**, the
Connect dialog gains a read-only password panel at the bottom, so the recipient can grab the secret right
here — the credential lines point them *"(shown below)"*:

![Connect — a share using a shared TransferHUB password](img/10b-connect-shared.png)

If either channel uses **TransferHUB (per user)**, the recipient manages their own personal secret
right here — the Connect dialog gains a password box below the commands. Like the shared secret, it is
**stored encrypted so it can be revealed again** — never lost after a single showing — but this one is
the recipient's own to **reset**:

![Connect — a per-user TransferHUB password, with reveal / copy / reset](img/11-connect-password.png)

**Getting your personal password.** The very first time, that panel offers a single **🔑 Generate my
TransferHUB password** button — this is where a recipient *obtains* their secret, with no curator
involved:

![First-time — generate your personal password](img/11a-personal-generate.png)

**Viewing and resetting it.** Once generated, the password is **obfuscated by default** but fully
self-managed — and because it is stored encrypted it can always be shown again, never lost after a
single viewing:

![Manage your personal password — reveal, copy, or reset](img/11b-personal-reset.png)

- **👁 Reveal / hide** — toggles the masked value so you can read it.
- **Copy** — copies the password to the clipboard (whether shown or hidden).
- **🔁 Reset** — mints a brand-new personal password *right here*; the previous one stops working
  immediately. This is the recipient's own reset — no curator, no ticket.

The same personal secret works for whichever channels are set to *per user* — one password for both
mounting and CLI download — and it's fully **self-service**, affecting no other recipient.

**Getting a *shared* password.** A shared secret shows up in the recipient's Connect dialog too — as a
**read-only, obfuscated** field they can reveal (👁) and copy:

![The shared password panel — reveal and copy, no reset](img/10c-shared-password.png)

Because it's stored encrypted, a recipient can **come back and grab it anytime** — it's never "shown
once and then lost." The one thing they *can't* do is change it: a shared secret has **no Reset button**,
because it belongs to the whole share. **Only an internal curator rotates it** (Settings tab, §5.3),
and rotating invalidates the old one for everyone at once. (A *per-user* secret, by contrast, is the
recipient's own to reset — see above.)

> **CLI examples** (URLs come from the Connect dialog):
> ```bash
> # Mount (WebDAV)
> #   open the WebDAV URL in Finder / Explorer, or:  rclone mount :webdav: ./share --webdav-url <URL>
>
> # Whole share as a zip
> curl -u <you>:<password> "https://<host>/share-archive/<token>?fmt=zip" -o share.zip
>
> # A single file (raw)
> curl -u <you>:<password> "https://<host>/share-file/<token>?path=readme.txt" -o readme.txt
> ```

### 7.3 Pulling a share over SFTP / SCP / rsync

A share can also be enabled for **SSH-based transfer** (Settings tab → *SFTP / SCP / rsync*, §5.3).
When it is, a recipient can pull it with the standard tools they already use for automation — no browser,
no WebDAV. It's **download-only** (uploads still go through the gated `incoming/` flow, §8).

- **How they connect** — the recipient SSHs to the **SFTP gateway** with their **directory username +
  directory password** (the same credential as a WebDAV mount). They land in a personal **"My Shares"**
  folder that lists *exactly* the shares they're a recipient of, each as a sub-folder named after the
  share. There is no shell — only file transfer.
- **The commands** (pre-filled in the Connect dialog):
  ```bash
  sftp -P 2222 <you>@<gateway>                       # browse interactively; then: ls, get <share>/file
  rsync -av -e 'ssh -p 2222' <you>@<gateway>:<share>/ ./<share>/   # pull a whole share
  scp  -P 2222 <you>@<gateway>:<share>/FILE .         # one file
  ```

> **Why this is safe.** The gateway's `sshd` authenticates the directory password and runs the session
> **as the recipient's own account** (via SSSD/PAM), so the kernel enforces every file's POSIX/NFS ACL —
> the exact same guarantee as the setuid storage-broker (**Amt-02**). The session is **chrooted** into
> the per-user landing (built from recipiency), forwarding/tunnels are disabled, and everything is
> mounted **read-only**. A member of another partner sees none of these shares. Enabling/disabling SSH is
> per-share and independent of the WebDAV/HTTPS channels.

### 7.4 Browse & download in the browser

![Browse a share](img/12-browse.png)

**Clicking a share** opens a scoped explorer over just that share, in the same dark chrome as the rest
of the product. A **breadcrumb** across the top (share name → folders, current folder inert) shows and
navigates where you are. The recipient can open folders, download individual files, tick several
files/folders for **one** combined archive (pick the format), or grab the whole share from the footer —
which also states the setuid guarantee. Every read is served **setuid as the recipient** — they only
ever get bytes their own account is allowed to read, and can never escape the share's boundary. On a
**read-write** share this is also where they upload and track contributions (§8.4).

> **Under the hood.** *My Shares* is **`apihub`** `GET /api/shared-links` — the caller's active `links`
> where they are a recipient directly or via a group (it also returns the share's volume, path and auth
> modes for the row's location + credential lines). **Browse/download** runs browser →
> **`datamover-nginx`** → `apihub` (token + recipiency check) → **`storage-broker`**, which forks, drops
> to the recipient's uid/gid (`setgroups`/`setgid`/`setuid`) and reads — so the kernel hands back only
> bytes that account may read, and directory traversal is confined under the share root. **Connect**
> (mount / CLI) authenticates through **`webdav-auth`** (§4). A per-user password is revealed by `apihub`
> **Fernet-decrypting** the stored secret; *Reset* mints a fresh random one (new hash + re-encrypt),
> which invalidates the old immediately.

---

## 8. Read-write shares & gated uploads

By default a share is **read-only** — recipients download, nothing flows back. Making a share
**read-write** lets recipients *contribute files into it*. Because those uploaders are external
partners, TransferHUB treats every inbound file as untrusted and runs it through a **gate** before it
is ever visible:

```
upload (any channel)  →  quarantine (off any share)  →  antivirus / EDR scan  →  internal approval  →  promoted into the share
                                                              │                        │
                                                         infected → discarded     rejected → discarded
```

Three rules hold throughout:

- **Writes go into `incoming/` only.** Every read-write share has a dedicated **`incoming/`** folder at
  its root — the *sole* location a recipient may write into. The rest of the share stays read-only to
  recipients. An upload aimed anywhere else is refused: the browser portal targets `incoming/`
  automatically, and a mount/CLI write to any other path is rejected (**403**). The folder is created
  when the share is made read-write and carries the same recipient access as the rest of the share, so
  approved uploads are readable there just like curated content.
- **Add-only.** A recipient can only *add* files. They can never modify, overwrite, or delete anything
  already in the share — not the curated content, not even their own earlier uploads. A name that
  already exists inside `incoming/` is refused, never overwritten.
- **Nothing is visible until approved.** A quarantined upload does not appear in the share, is not
  downloadable, and is invisible to other recipients until an internal reviewer approves it. Until then
  it exists only in a staging area off to the side.

### 8.1 Making a share read-write

A curator turns on uploads with the **Uploads** control in the Settings tab — either at creation
(§3.2) or later from the edit modal (§5.3). Enabling it provisions the share's **`incoming/`** drop
folder on the spot (idempotent — flipping a share to read-write later creates it too):

![Uploads set to Read-write](img/22-newshare-uploads.png)

A read-write share is flagged in the **Shares list** so its nature is obvious at a glance:

![Read-write badge in the Shares list](img/23-rw-badge.png)

### 8.2 The upload gate

All **three channels** a recipient can use — the **browser portal**, a **WebDAV mount** (drag a file
in), and the **CLI** (`curl -T` / `rclone`) — funnel through the *same* gate, so behaviour is identical
however the file arrives. In every case the write must land in **`incoming/`** (the portal does this
for you; a mount/CLI path outside `incoming/` is rejected before anything is staged):

1. **Quarantine** — the bytes are written to a private staging area that is **not part of any share**
   (owned by the service, unreadable by recipients).
2. **Scan** — the file is streamed to the antivirus/EDR engine (**ClamAV** in the demo; **Trend Micro**
   in production). A hit (e.g. the EICAR test
   signature) marks the upload **infected**, and the quarantined bytes are **discarded immediately** —
   it never reaches a reviewer.
3. **Await approval** — a clean file becomes **pending**, waiting for an internal reviewer.

> **WebDAV is inherently add-only.** The mount exposes only `PUT` (upload); there is no `DELETE`,
> `MOVE`, or `MKCOL`. So even at the protocol level a mounted recipient can add files but cannot alter
> or remove what's already curated.

### 8.3 Reviewing uploads — the approvals queue (internal)

Every pending contribution lands in the internal **Upload approvals** queue. The nav item carries a
badge with the count still awaiting review:

![The Upload approvals queue](img/24-approvals-queue.png)

Each row shows the file, **who** uploaded it, the **share and destination path** the uploader chose,
the **scan verdict**, and the current status. The reviewer acts per file:

- **Approve** — the file is **promoted** out of quarantine into the share under **`incoming/`** (at the
  uploader's chosen sub-path within it) and granted the recipients' read access, exactly like curated
  content. This is **add-only**: if a file already exists at that path the promotion is refused (**409**)
  rather than overwriting it. The promote step re-checks the `incoming/` confinement as its
  authoritative last line, since promotion runs as root.
- **Reject** — the quarantined bytes are **discarded** and the upload is marked rejected.

**Infected** uploads arrive already blocked (their bytes were discarded at scan time); the reviewer
can only clear them from the list. Approvals and rejections are written to the **immutable audit log**
with the reviewer's identity.

### 8.4 Uploading & tracking contributions (external)

For a read-write share, the recipient's **Browse** view (§7.3) gains two controls — an upload button
that **names its destination** (e.g. **⬆ Upload to reports**, matching the current breadcrumb folder)
and **📥 My uploads · N** (with a running count):

![Upload controls in the share browser](img/25-external-upload.png)

- **⬆ Upload to \<folder\>** uploads a file **into the folder currently open** in the browser — the
  button spells out the destination because the breadcrumb *is* the destination and that is easy to get
  wrong. The moment it's uploaded the recipient sees the scan outcome: *pending internal approval* for a
  clean file, or *blocked — failed the virus scan* for an infected one.
- **📥 My uploads** shows the recipient a running list of **their own** contributions to this share and
  where each one stands:

![My uploads — status of each contribution](img/26-my-uploads.png)

The statuses a recipient sees are **⏳ Pending approval** (clean, waiting on a reviewer), **✓ Approved —
now in the share** (promoted, and now visible in the listing below), **🦠 Blocked (infected)**, and
**✕ Rejected**. A recipient only ever sees their **own** uploads, never anyone else's.

The same thing works from a mount or the command line — the file is quarantined and scanned identically:

```bash
# WebDAV mount: just drag a file in, or
curl -u <you>:<password> -T ./report.csv "https://<host>/dav/<token>/reports/report.csv"

# CLI upload (no mount)
curl -u <you>:<password> -T ./report.csv "https://<host>/share-upload/<token>/reports/report.csv"
```

Both land as **pending** in the approvals queue exactly like a portal upload — there is no channel that
bypasses the gate.

### 8.5 Why it's gated

Accepting files from an external partner is the riskiest direction of transfer, so the pipeline is
deliberately conservative: the bytes are **isolated** before anyone can touch them, **scanned** by a
real AV/EDR engine, and held until a **human on the inside** signs off — and even then they can only
**extend** the share, never rewrite it. It gives partners a genuine drop-box while keeping the curator
in full control of what actually enters the shared space.

> **Current limits (v1 — worth stating).** A per-share **`incoming/` folder quota** now caps how much a
> share can hold (§8.6), but the pending queue still has **no TTL or re-scan at approval time** — a file
> approved days later was scanned against the signatures current when it *arrived*, not at promotion. And
> reviewer notification is **pull, not push**: the approvals nav badge only helps someone already logged
> in; there is no email/alert when an upload lands. These are deliberate first-version simplifications,
> not security guarantees — a re-scan-on-promote and reviewer notifications are the obvious next steps.

### 8.6 Folder quota on `incoming/`

A read-write share can carry a **quota** on its `incoming/` folder — a cap on the *total* size a partner's
contributions may occupy. A curator sets it in the share editor's **Settings** tab (the **Upload quota**
field, in MB) right under the Read-write toggle; the field shows the current usage and the effective cap.
Leave it **blank** to inherit the system default (`FEX_INCOMING_QUOTA_DEFAULT_BYTES`, unlimited unless the
operator sets it), or enter **0** for explicitly unlimited.

Enforcement is a **folder quota** applied in software — not a kernel/filesystem project quota — so it
behaves identically on the dev stand-in and on production Lustre. It is checked in two places:

- **At upload** — the portal/WebDAV/CLI ingest rejects a contribution up front (HTTP **507**) if the
  promoted content already in `incoming/` **plus** the uploads still awaiting review **plus** the new file
  would exceed the cap. The contributor is told the folder is full.
- **At approval** — the root **`/txhub/promote`** step is the authoritative guard: it re-measures
  `incoming/` and refuses (**507**) to promote a file that would push the folder over its cap, leaving the
  bytes safely in quarantine (a reviewer can still reject them, or a curator can raise the quota). This
  matters because several uploads can sit pending at once, or the cap can be lowered after they arrived.

Raising or clearing the quota takes effect immediately for the *next* upload/approval; content already in
`incoming/` is never touched. *(Production may additionally set a real Lustre project quota on the folder as
kernel-level defence-in-depth — that's an operator choice layered on top of this application check.)*

> **Under the hood.** All three channels converge on one ingest path. The **portal** POSTs multipart to
> **`apihub`** `/action/share/{id}/upload`; **WebDAV PUT** and **CLI** hit **`datamover-nginx`**, which —
> after `webdav-auth` authenticates them — diverts writes to `apihub` `/internal/upload` (nginx can't put
> a URI on a `proxy_pass` inside an `if`/named-location, so the PUT is routed via `error_page 418 → @named`
> + `rewrite … break`, which preserves the method **and** body). `apihub` streams the bytes to the
> **`storage-broker`** `/txhub/quarantine` (written `0600` under `…/txhub_quarantine/<id>/`, **off every
> share**), then `/txhub/scan` streams them to **`clamav`** over INSTREAM (TCP 3310). A hit → *infected*,
> discarded; clean → *pending* row in `txhub_uploads` (**`postgres`**). On approval, `/txhub/promote`
> does an `os.rename` from quarantine into the share at the uploader's path (**add-only**: a colliding
> name is refused with 409, never overwritten) and `setfacl`s recipient read on the new file. WebDAV is
> inherently add-only — the mount only exposes `PUT`, no `DELETE`/`MOVE`/`MKCOL`.

---

## 9. Requesting changes (3rd-party)

3rd-party recipients can't create or edit shares themselves — but they can **ask**. A recipient submits a
**change-request** (a new share, or changes to one they already hold), and an internal VCC reviews it and
applies it with the normal share tools. **Nothing changes until a reviewer approves it.** This replaces
the older per-file request flow.

### 9.1 Submitting a request (recipient)

On the partner portal, **Requests → New request** opens a bundled request builder — the same editor
chrome the VCC uses, in "request mode". Pick a **target** (a new share, or one you already have), then
fill in the tabs; one request can carry several changes at once.

**Files** — request hardlinks by **picking them**:

![Request modal — Files tab](img/27-request-files.png)

Because a recipient can't browse the source volume freely, the inline **Browse & pick** list only shows
what their own account can read — it *is* the setuid, kernel-ACL-enforced explorer, embedded right in the
Files tab.

This is the crux of the security model: **a recipient can only pick files they can already read**, so
every requested hardlink passes the Amt-02 read pre-check *by construction* — a request can never ask for
access the recipient doesn't already have. (A VCC can still deliberately override at apply time, per §5.1,
but a plain request can't.) **Remove** works the other way: it lists the share's current contents (which
the recipient can already see) to tick.

**Recipients** — request that people or groups be added or removed, scoped to this share:

![Request modal — Recipients tab](img/29-request-recipients.png)

**Settings** — request a new lifetime (extend / renew) or that the share be made **read-write** so the
partner can contribute uploads (§8).

Every request needs a **justification**, and the footer keeps a running summary of the change-set. After
submitting, the recipient tracks it under **My requests** — pending, approved, or denied, with the
reviewer's note:

![My requests](img/30-my-requests.png)

### 9.2 Reviewing a request (VCC)

Each request lands in the internal **Share requests** queue with the requested changes, who asked, the
target share, and the justification:

![Share requests queue](img/31-vcc-queue.png)

**Review** opens the share's editor (or the create modal for a new share) **pre-filled** with the
request — the picked files staged as pending adds, recipient changes reflected, read-write pre-selected —
behind a banner naming the requester and quoting their justification:

![Review — the editor pre-filled from the request](img/32-vcc-review.png)

The reviewer then applies it with the **normal tools**, so every guard still runs: **Apply changes** runs
the ACL pre-check on the staged adds (§5.1), *Save recipients* re-checks the widened audience, extend is
set on **Publish**, and read-write is saved on the Settings tab. When done, **Mark request
approved** (or **Deny…** with a note) records the outcome. Nothing is auto-applied — approval is the
reviewer's deliberate act, and both the request and the underlying share changes are written to the audit
log.

> **Under the hood.** A request is a row in **`postgres`** `txhub_share_requests` — a JSONB **change-set**
> (`add_files` as *picked source paths*, `remove_files`, `recipients`, `extend`, `enable_uploads`, or a
> `new_share`) plus a justification and `pending → approved | denied` status. The 3P endpoints
> (`/action/share-request`, `/api/my-share-requests`) run entirely in **`apihub`**; the **`storage-broker`**
> is *not* touched until a VCC actually applies the change through the normal tools. The Add-files picker
> is **`apihub`** `/api/files` browsed **setuid** by the `storage-broker`, so a 3P can only pick files
> their own account can read — which is why every requested hardlink passes the Amt-02 pre-check by
> construction. `resolve` only records the outcome and audits it; it never mutates the share itself.

---

## 10. Security model

Everything above rests on a few invariants worth stating plainly:

- **Identity is always the directory user.** No authentication mode changes *who* the recipient is —
  only how they prove it. The file is always served setuid as that directory account.
- **The kernel is the final authority.** Browse, download, archive, and WebDAV all drop to the
  recipient's uid/gid before touching the filesystem, so a POSIX/NFS ACL denial is a clean 403.
  TransferHUB cannot hand over a byte the recipient's own account can't read.
- **Hardlinks don't widen access on their own.** A file is only linked into a share if every recipient
  can already read it at its real path (re-checked whenever the audience grows). The sole exception is
  a **VCC curator's explicit override**, which *does* grant access — but only for a VCC, only with a
  confirmation, and always flagged (⚠ granted) and written to the immutable audit log (§5.1).
- **The pre-check is defence-in-depth; the kernel is the invariant.** The Amt-02 read pre-check runs when
  files are added and when recipients are added, but it can't re-run for *every* later drift — someone
  added to a `grp-3pp-*` group in AD afterward, or a source that has since moved. That's acceptable
  because it was never the real guarantee: whoever reaches a file, the **setuid read still enforces that
  account's own ACL**, so a hardlink can never serve bytes the reader isn't already entitled to. The
  pre-check keeps un-readable files out of the share by construction; the kernel is what makes it true.
- **Directory passwords are verified by the directory, never stored by us.** In *Directory
  authentication* mode the credential is handed to `pamtester` **in flight** and checked by SSSD against
  AD/LDAP over StartTLS — TransferHUB sees it only transiently and **never persists it**. *TransferHUB*
  app-passwords are random secrets we generate, stored **salted-hashed** (for verification) *and*
  **Fernet-encrypted** at rest (so the owner — and, for a shared secret, every recipient — can reveal
  them again); they never touch the directory.
- **A shared secret is readable by every recipient of the share.** By design a *TransferHUB (shared)*
  password can be revealed in-portal by anyone the share targets — **including anyone AD later adds to a
  targeted group**. It is one secret for the whole audience; use *per-user* secrets where per-recipient
  isolation matters (§4).
- **Visibility is time-boxed and deliberate.** A share is invisible until published and lapses back
  to Draft automatically; there are no standing, open-ended grants.
- **Inbound files are untrusted until proven otherwise.** On a read-write share, every upload —
  whatever the channel — is quarantined off any share, antivirus/EDR-scanned, and withheld until an
  internal reviewer approves it. Uploads are strictly **add-only** (a colliding path is refused, never
  overwritten), so a partner can contribute to the shared space but can never alter or remove what a
  curator put there (§8).
- **Requests can't widen access on their own.** A 3rd-party can only *request* changes, and can only
  pick files the setuid explorer already lets them read — so a requested hardlink passes the read
  pre-check by construction. A VCC reviews and applies every request through the normal guarded tools;
  nothing a partner asks for takes effect until an internal reviewer deliberately approves it (§9).

---

## 11. Production & high availability (F5)

Everything shown in this guide runs, in the demo, as **one container per process on a single host** —
one `apihub`, one `datamover-nginx`, one `postgres`. That's ideal for a laptop and terrible for a
datacenter: any one of those is a single point of failure. A production deployment keeps the *exact same
processes* but **replicates the stateless ones, clusters the stateful ones, and fronts every entry point
with an F5 BIG-IP pair.** Nothing about the security model changes — the kernel still enforces every ACL
setuid — because the property that makes scale-out safe was designed in from the start (more below).

![TransferHUB production HA reference with F5 BIG-IP](img/ha-architecture.png)

> *Editable source: [`img/ha-architecture.svg`](img/ha-architecture.svg). Reference topology — exact
> node counts, VIP layout, and persistence profiles are sizing decisions per site.*

### F5 BIG-IP — the front door

A single **BIG-IP LTM Active/Standby pair** fronts all three public entry points as **virtual servers
(VIPs)**:

| VIP | Backs | Load-balancing | TLS |
|---|---|---|---|
| **Internal portal** | the `frontend-internal` pool | round-robin | terminated at F5 |
| **Partner portal** | the `frontend-external` pool | round-robin | terminated at F5 |
| **Datamover** | the `datamover-nginx` pool on the storage-access nodes | **source-address persistence** | terminated at F5 |

The pair runs **Active/Standby with floating VIPs and connection mirroring**: the standby unit carries no
traffic until the active fails, at which point the VIPs float over and in-flight connections survive.
Every pool member sits behind an **F5 health monitor** (an HTTPS probe of each tier's `/healthz`), so a
dead or draining node is pulled from rotation before a user lands on it.

The one place load-balancing policy matters is the **datamover VIP**. Browser downloads are stateless and
round-robin freely, but **WebDAV mounts and long CLI transfers** (rclone, `curl`) hold a connection open
and expect to keep talking to the same back end, so that VIP uses **source-address persistence**. The two
portal VIPs need no persistence at all — see the next point.

### Control plane — stateless, scale out horizontally

The frontends and the application are **stateless**, so they scale by simply running **N replicas** behind
their VIP:

- **`frontend-internal` / `frontend-external`** — nginx serving the SPA and proxying the API. Nothing is
  kept on the box; any replica is interchangeable.
- **`apihub`** — the FastAPI application. Sessions are **signed cookies** (the session state travels in the
  cookie, verified with `SESSION_SECRET`), not server-side session objects. That is the detail that lets
  the F5 skip sticky sessions entirely: **any `apihub` replica can serve any request**, because none of
  them "owns" a user. Add replicas to add capacity; lose one and the F5 monitor routes around it with no
  user impact.

The **database is the one stateful piece of the control plane**, so it's clustered rather than replicated
blindly: a **PostgreSQL primary + synchronous replica managed by Patroni**, which promotes the replica
automatically on primary failure. **WAL archiving to off-box object storage** gives point-in-time recovery
on top of the hot standby. Postgres holds only control-plane rows — shares, links, recipients, upload
state, app-password hashes, audit — **never user file bytes**, so even a full restore never touches Lustre.

### Data plane — storage-access nodes

The data plane is the interesting part, because it *touches user files* and must therefore enforce ACLs —
yet it still scales out. The trick is that each **storage-access node is self-contained**: it runs the
full datamover stack (`datamover-nginx` → `storage-broker` → `webdav-auth` → `upload-server`) and
**mounts Lustre + NetApp locally and is SSSD-joined to the directory.**

Because every node has the same mounts and the same directory view, the **setuid serve is entirely
node-local**: when `storage-broker` drops to the recipient's uid/gid and reads a file, the kernel on
*that* node enforces *that* user's POSIX/NFS ACL against the *same* filesystem — identically on every
node. So the F5 can spread mounts and downloads across nodes A, B, … purely for capacity, and the
security guarantee is unchanged: **the kernel is still the final authority, on whichever node handled the
request.** Scaling the data plane is "add another identical node to the datamover pool."

The antivirus engine is pooled the same way — a **clamav pool** the storage-broker streams quarantined
uploads to (INSTREAM :3310) — so scanning capacity grows with upload volume and no single scanner is a
bottleneck. In production the pool is the site's enterprise EDR — **Trend Micro** — rather than ClamAV.

Critically, the storage-access nodes stay on an **isolated back-end segment** — the production equivalent
of the demo's `fexinternal` network. The header-trusting daemons (`storage-broker`, `webdav-auth`,
`upload-server`, `clamav`) are reachable **only** through `datamover-nginx`, which is the only thing the
F5 datamover VIP points at. Horizontal scale doesn't widen that blast radius; it just adds more nodes to
the same walled segment.

### Enterprise systems — already HA, outside TransferHUB

The systems the demo *stands in* for are, in production, **already clustered** and are consumed as HA
services rather than run by TransferHUB:

- **Nexus DA (SSO / AD)** — OIDC + LDAP over StartTLS; the corporate identity platform, HA in its own right.
- **Lustre** — parallel filesystem with clustered MDS/OSS; the share volumes live here.
- **NetApp** — HA filer serving `/home` (per-user `0700`) and `/shared`.
- **StarFish** — catalog REST, *advisory only* (the storage-broker remains the real read/enforcement point,
  so a StarFish outage degrades listings but never gates access).
- **Prometheus + Grafana** — HA monitoring, scraping every replica.

### What survives what — failure modes at a glance

| If this fails… | …the user sees | Why |
|---|---|---|
| One `apihub` / frontend replica | nothing | F5 health monitor routes around it; stateless, no sticky sessions |
| The active F5 unit | a brief blip, then normal | standby takes the floating VIPs with connection mirroring |
| One storage-access node | in-flight mounts on *that* node reconnect; others unaffected | source-addr persistence re-pins to a healthy node; serve is node-local |
| The PostgreSQL primary | a few seconds' pause on writes | Patroni promotes the sync replica automatically |
| One clamav instance | nothing | uploads scan against the remaining pool members |
| StarFish | stale/absent *advisory* listings only | the storage-broker, not StarFish, is the read + enforcement point |

> **Under the hood.** Nothing in this section adds a new component — it's the same containers from the
> Architecture overview, replicated and clustered. The two properties that make it work were built into
> the design, not bolted on for HA: **signed-cookie sessions** (so `apihub` needs no sticky sessions and
> any replica serves any request) and **node-local setuid serving** (so the kernel enforces the same ACL
> on every storage-access node against the same shared filesystem). F5 supplies TLS offload, health
> monitoring, and persistence; Patroni supplies database failover; Lustre/NetApp/Nexus DA are consumed as
> the already-HA enterprise services they are.
