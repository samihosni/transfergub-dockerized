-- txhub shares: first-class, curatable hardlink-share containers.
--
-- A share is a real dir <vol>/txhub_shares/<slug>/ (root:root 0700 + a POSIX ACL granting
-- the recipients traverse+read). Files are hardlinked in over time -- each gated by the
-- lister's ACL pre-check (only files the recipients can already read at their real path,
-- so a hardlink never grants access; Amt-02). Links reference a share; reaping is
-- driven by the SHARE (delete/expiry), not by link-revoke -- except `ephemeral`
-- quick-shares, which the reaper cleans when their last link dies.
--
-- Idempotent: safe to (re-)apply on an empty OR a populated DB. Runs after 01-schema.sql.

CREATE TABLE IF NOT EXISTS txhub_shares (
    id               BIGSERIAL   PRIMARY KEY,
    slug             TEXT        UNIQUE NOT NULL,        -- lister token_urlsafe(16) id (= dir basename)
    name             TEXT        NOT NULL,               -- human label
    share_dir    TEXT        NOT NULL,               -- real <vol>/txhub_shares/<slug>
    volume           TEXT        NOT NULL,               -- the single mount root it lives on
    created_by       TEXT        NOT NULL,
    created_by_role  TEXT        NOT NULL,
    recipient_users  TEXT[]      NOT NULL DEFAULT '{}',  -- allow-list (bare usernames) = the applied ACL
    recipient_groups TEXT[]      NOT NULL DEFAULT '{}',  -- allow-list (IdP group CNs)
    ephemeral        BOOLEAN     NOT NULL DEFAULT false, -- true = quick-share; reaped when its last link dies
    status           TEXT        NOT NULL DEFAULT 'active',  -- active | deleted
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at       TIMESTAMPTZ,                        -- NULL = no TTL (enforcement deferred)
    reaped_at        TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_txhub_ns_created_by ON txhub_shares (created_by);
CREATE INDEX IF NOT EXISTS idx_txhub_ns_reap
    ON txhub_shares (status, expires_at) WHERE reaped_at IS NULL;

-- Per-file source ledger: what each hardlink in a share was made FROM. Needed to (a) re-verify
-- Amt-02 when a recipient is ADDED (re-open each source AS the new recipient at its real path),
-- (b) remove individual entries, (c) show provenance. Written on every add; rows removed on
-- per-entry remove or whole-share delete (cascade). Shares created before this table exists have
-- no rows -> adding a recipient to them is refused (origins can't be re-verified).
CREATE TABLE IF NOT EXISTS txhub_share_files (
    id          BIGSERIAL   PRIMARY KEY,
    share_id    BIGINT      NOT NULL REFERENCES txhub_shares(id) ON DELETE CASCADE,
    rel_path    TEXT        NOT NULL,               -- path inside the share (e.g. public/readme.txt)
    source_path TEXT        NOT NULL,               -- real source path the hardlink was made from
    link_type   TEXT        NOT NULL DEFAULT 'hardlink',
    granted     BOOLEAN     NOT NULL DEFAULT false, -- true = force-added past the source ACL check (a VCC
                                                    --   deliberately GRANTED access the recipient lacked; audited)
    added_by    TEXT,
    added_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (share_id, rel_path)
);
ALTER TABLE txhub_share_files ADD COLUMN IF NOT EXISTS granted BOOLEAN NOT NULL DEFAULT false;
CREATE INDEX IF NOT EXISTS idx_txhub_share_files_share ON txhub_share_files (share_id);

-- Per-share WebDAV auth mode. Native mounts can't do OAuth2, so /dav authenticates HTTP Basic.
--   'sssd'         -> verify the recipient's DIRECTORY password via the SSSD sidecar (default).
--   'app_password' -> verify a random secret WE issue + store hashed. The login is still the
--                     directory username; only the credential differs. Scope decides whose secret:
--     'shared'        one secret for the whole share (webdav_pw_hash), distributed by the creator.
--     'per_recipient' each recipient self-issues their own (txhub_webdav_passwords).
-- Identity/setuid is unchanged in every mode -- the user is always served AS their directory self,
-- so the kernel ACL still enforces (Amt-02); the mode only changes how they prove who they are.
ALTER TABLE txhub_shares ADD COLUMN IF NOT EXISTS webdav_auth_mode TEXT NOT NULL DEFAULT 'sssd';
ALTER TABLE txhub_shares ADD COLUMN IF NOT EXISTS webdav_pw_scope  TEXT;   -- 'shared' | 'per_recipient'
-- webdav_pw_hash is the share's SHARED app-password hash. It is CROSS-CHANNEL: the same shared
-- secret backs whichever channel(s) are in app_password+shared mode (WebDAV and/or HTTPS), so a
-- recipient never juggles two secrets. Likewise txhub_webdav_passwords below is the per-recipient
-- app-password, used by whichever channel(s) are in per_recipient mode. (Legacy webdav_* names.)
ALTER TABLE txhub_shares ADD COLUMN IF NOT EXISTS webdav_pw_hash   TEXT;   -- shared-secret hash (any channel, scope='shared')
-- The shared secret is ALSO kept encrypted at rest (Fernet, like the per-recipient store) so a
-- RECIPIENT can reveal/copy it from their own portal at any time. Rotation stays curator-only;
-- recipients get read-only visibility, never a reset. (Verification still uses webdav_pw_hash.)
ALTER TABLE txhub_shares ADD COLUMN IF NOT EXISTS webdav_pw_enc    TEXT;   -- shared-secret ciphertext (reveal to recipients)

-- HTTPS direct-download authentication, configured INDEPENDENTLY of WebDAV. Governs the
-- script/CLI download endpoints (/share-file, /share-archive), NOT the browser portal (always
-- OAuth2). 'off' = direct HTTPS disabled (portal-only, the default); 'sssd' = directory password;
-- 'app_password' = the share's issued secret (scope shared | per_recipient, same store as WebDAV).
ALTER TABLE txhub_shares ADD COLUMN IF NOT EXISTS https_auth_mode  TEXT NOT NULL DEFAULT 'off';
ALTER TABLE txhub_shares ADD COLUMN IF NOT EXISTS https_pw_scope   TEXT;   -- 'shared' | 'per_recipient'

-- SFTP/SCP/rsync (SSH) download access, configured INDEPENDENTLY of the HTTP channels. 'off' = the
-- share is NOT exposed over SSH (default); 'sssd' = recipients pull it via sftp/scp/rsync using their
-- DIRECTORY password (the sftp-gateway sshd authenticates via pam_sss and runs the session AS the
-- recipient, so the kernel ACL enforces exactly like the setuid broker -- Amt-02). Download-only for
-- now (keys / gated upload come later). A per-user 'My Shares' landing lists every sftp-enabled share
-- the caller receives; the reconciler materializes it from recipiency.
ALTER TABLE txhub_shares ADD COLUMN IF NOT EXISTS sftp_auth_mode   TEXT NOT NULL DEFAULT 'off';

CREATE TABLE IF NOT EXISTS txhub_webdav_passwords (
    id           BIGSERIAL   PRIMARY KEY,
    share_id     BIGINT      NOT NULL REFERENCES txhub_shares(id) ON DELETE CASCADE,
    username     TEXT        NOT NULL,               -- bare directory username
    pw_hash      TEXT        NOT NULL,               -- pbkdf2_hmac, used for VERIFICATION
    pw_enc       TEXT,                               -- Fernet-encrypted plaintext, so the OWNER can
                                                     --   reveal/copy their own secret later (encrypted
                                                     --   at rest; never stored in plaintext)
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at TIMESTAMPTZ,
    revoked_at   TIMESTAMPTZ,
    UNIQUE (share_id, username)
);
ALTER TABLE txhub_webdav_passwords ADD COLUMN IF NOT EXISTS pw_enc TEXT;
CREATE INDEX IF NOT EXISTS idx_txhub_webdav_pw_share ON txhub_webdav_passwords (share_id);

-- Read-only vs read-write shares. 'ro' (default) = recipients can only download. 'rw' = recipients
-- may ALSO contribute uploads (add-only), but every inbound file is quarantined + AV/EDR-scanned +
-- internally approved before it is promoted into the share (see txhub_uploads).
ALTER TABLE txhub_shares ADD COLUMN IF NOT EXISTS access_mode TEXT NOT NULL DEFAULT 'ro';  -- 'ro' | 'rw'

-- Folder quota on a R/W share's incoming/ directory (the only writable location). This is an
-- APPLICATION-level per-folder byte cap: the dev Lustre stand-in is a shared sub-directory with no
-- kernel project-quota support, so it is enforced in software at the root-run promote choke point plus
-- a pre-check at upload time (prod may additionally layer a real `lfs setquota` as defense-in-depth).
-- NULL = inherit the global default (FEX_INCOMING_QUOTA_DEFAULT_BYTES); 0 = unlimited; >0 = byte cap.
ALTER TABLE txhub_shares ADD COLUMN IF NOT EXISTS incoming_quota_bytes BIGINT;  -- NULL=default, 0=unlimited

-- The gated inbound pipeline: each partner upload lands in quarantine, is scanned, then waits for an
-- internal (VCC/ZA) approval before the lister promotes it into the share at the uploader-chosen path.
CREATE TABLE IF NOT EXISTS txhub_uploads (
    id              BIGSERIAL   PRIMARY KEY,
    share_id        BIGINT      NOT NULL REFERENCES txhub_shares(id) ON DELETE CASCADE,
    uploaded_by     TEXT        NOT NULL,               -- bare directory username of the contributor
    filename        TEXT        NOT NULL,               -- basename
    dest_rel_path   TEXT        NOT NULL,               -- uploader-chosen path INSIDE the share
    quarantine_path TEXT        NOT NULL,               -- real path in the quarantine area (off the share)
    size_bytes      BIGINT,
    channel         TEXT,                               -- 'portal' | 'webdav' | 'cli'
    status          TEXT        NOT NULL DEFAULT 'scanning',
      -- scanning -> pending (clean) | infected | error ;  pending -> approved | rejected
    scan_engine     TEXT,                               -- e.g. 'clamav'
    scan_result     TEXT,                               -- 'clean' | '<signature>' | error text
    scanned_at      TIMESTAMPTZ,
    reviewed_by     TEXT,
    reviewed_at     TIMESTAMPTZ,
    review_comment  TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_txhub_uploads_share  ON txhub_uploads (share_id);
CREATE INDEX IF NOT EXISTS idx_txhub_uploads_status ON txhub_uploads (status);

-- Links reference a share (first-class shares). The legacy per-link columns
-- (txhub_backed / share_dir / share_reaped_at, from 01) stay during transition.
ALTER TABLE links ADD COLUMN IF NOT EXISTS share_id BIGINT REFERENCES txhub_shares(id);
CREATE INDEX IF NOT EXISTS idx_links_share_id ON links (share_id);

-- Backfill: adopt any pre-existing per-link shares into the first-class table.
-- Empty on a fresh DB. Each share dir has a unique slug, so ON CONFLICT is the re-run guard.
INSERT INTO txhub_shares (slug, name, share_dir, volume, created_by, created_by_role,
                              recipient_users, recipient_groups, ephemeral, status, created_at, reaped_at)
SELECT DISTINCT ON (l.share_dir)
       regexp_replace(l.share_dir, '^.*/', '')                 AS slug,
       'Imported share'                                            AS name,
       l.share_dir,
       regexp_replace(l.share_dir, '/txhub_shares/[^/]+$', '')      AS volume,
       l.created_by, l.created_by_role,
       l.recipient_users, l.recipient_groups,
       true                                                        AS ephemeral,
       CASE WHEN l.share_reaped_at IS NOT NULL THEN 'deleted' ELSE 'active' END,
       l.created_at, l.share_reaped_at
FROM   links l
WHERE  l.txhub_backed AND l.share_dir IS NOT NULL
ORDER  BY l.share_dir, l.created_at
ON CONFLICT (slug) DO NOTHING;

UPDATE links l
SET    share_id = n.id
FROM   txhub_shares n
WHERE  l.share_dir = n.share_dir
  AND  l.share_id IS NULL;

-- ── Share change-requests ────────────────────────────────────────────────────
-- A 3P recipient can't self-serve shares, but can REQUEST a share be created or
-- changed (add/remove files, recipients, TTL, R/W). Each request is a bundled
-- change-set (JSON payload) that a VCC reviews and applies via the normal share
-- tools (nothing auto-applies). Replaces the old per-file request flow.
CREATE TABLE IF NOT EXISTS txhub_share_requests (
    id BIGSERIAL PRIMARY KEY,
    requester         TEXT   NOT NULL,                 -- 3P username (bare)
    requester_groups  TEXT[] NOT NULL DEFAULT '{}',    -- group snapshot at submit (context/audit)
    target_kind       TEXT   NOT NULL,                 -- 'new' | 'existing'
    target_share_id   BIGINT REFERENCES txhub_shares(id) ON DELETE SET NULL,  -- null for 'new'
    target_share_name TEXT,                            -- snapshot: existing share name OR requested new-share name
    payload           JSONB  NOT NULL,                 -- the bundled change-set
    justification     TEXT   NOT NULL,
    status            TEXT   NOT NULL DEFAULT 'pending',-- pending -> approved | denied  (approved = reviewed & applied)
    reviewed_by       TEXT, reviewed_at TIMESTAMPTZ, review_comment TEXT,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_share_requests_status    ON txhub_share_requests (status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_share_requests_requester ON txhub_share_requests (lower(requester));
