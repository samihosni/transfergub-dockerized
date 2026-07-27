-- FEX schema — reverse-engineered from the SQL in the apihub routes
-- (routes/{links,requests,upload,auth_routes}.py, auth/local_auth.py).
-- The repo only ships DDL for `users`; the other four tables exist solely
-- on the live VM1 Postgres, so this file is their first written-down form.
--
-- Two constraints are load-bearing:
--   * every timestamp is TIMESTAMPTZ — verify_link/verify_upload compare
--     rows against a tz-aware now(); a naive TIMESTAMP makes every
--     download 500 while logins still work.
--   * links.id / requests.id are integer serials — the app receives them
--     as `int = Form(...)` and echoes str(id).

-- No `users` table: login is SSO-only (Keycloak/OIDC), so the app stores no
-- passwords. Identity is a UPN string on the rows below; the IdP owns auth.

-- sessions: written on login, deleted on logout (never read back for auth —
-- the session cookie is validated by signature alone; audit trail only).
CREATE TABLE IF NOT EXISTS sessions (
    id          BIGSERIAL   PRIMARY KEY,
    session_id  TEXT        UNIQUE NOT NULL,
    user_id     TEXT        NOT NULL,
    user_email  TEXT,
    roles       TEXT[]      NOT NULL DEFAULT '{}',
    source      TEXT,
    expires_at  TIMESTAMPTZ NOT NULL,
    ip_address  TEXT,       -- TEXT, not INET: the app passes request.client.host as a plain string
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- requests: 3P access requests, reviewed by VCC users.
CREATE TABLE IF NOT EXISTS requests (
    id              BIGSERIAL   PRIMARY KEY,
    requester_id    TEXT        NOT NULL,
    requester_email TEXT,
    file_path       TEXT        NOT NULL,
    file_path_hash  TEXT        NOT NULL,
    link_type       TEXT        NOT NULL,               -- https | webdav | https-tar
    justification   TEXT        NOT NULL,
    requested_ttl_h INTEGER     NOT NULL,
    status          TEXT        NOT NULL DEFAULT 'pending',  -- pending | approved | denied
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    reviewed_by     TEXT,
    reviewed_at     TIMESTAMPTZ,
    review_comment  TEXT
);

-- links: presigned download links; dm_token is what the datamover's
-- auth_request subrequest looks up on every download.
CREATE TABLE IF NOT EXISTS links (
    id              BIGSERIAL   PRIMARY KEY,
    link_type       TEXT        NOT NULL,               -- https | webdav | https-zip | https-tar
    created_by      TEXT        NOT NULL,
    created_by_role TEXT        NOT NULL,               -- VCC_USER | ZA_USER
    recipient       TEXT,                               -- single-user BEARER link: setuid target whose ACL is enforced (datamover /dl)
    -- Multi-recipient AUTHENTICATED link (login required): an allow-list of who may use it.
    -- At download the caller must be in recipient_users OR a member of a recipient_group;
    -- the file is then served setuid AS THE CALLER (their own ACL — never a grant, Amt-02).
    recipient_users  TEXT[]     NOT NULL DEFAULT '{}',  -- bare usernames allowed to download
    recipient_groups TEXT[]     NOT NULL DEFAULT '{}',  -- IdP group names (bare CN, lowercased) allowed to download
    file_path       TEXT        NOT NULL,
    file_path_hash  TEXT        NOT NULL,
    expires_at      TIMESTAMPTZ NOT NULL,
    dm_token        TEXT        UNIQUE NOT NULL,
    request_id      BIGINT      REFERENCES requests(id),
    status          TEXT        NOT NULL DEFAULT 'active',   -- active | expired | revoked
    usage_count     INTEGER     NOT NULL DEFAULT 0,
    -- txhub: when true, file_path points into a per-share hardlink share
    -- (<vol>/txhub_shares/<id>/...) the lister built; share_dir must be reaped on
    -- revoke/expiry (the hardlink keeps the data alive until then).
    txhub_backed        BOOLEAN     NOT NULL DEFAULT false,
    share_dir       TEXT,                               -- real <vol>/txhub_shares/<id> dir, NULL if not txhub
    share_reaped_at TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at      TIMESTAMPTZ,
    revoked_by      TEXT
);
CREATE INDEX IF NOT EXISTS idx_links_created_by   ON links (created_by);
CREATE INDEX IF NOT EXISTS idx_links_request_id   ON links (request_id);
-- reaper sweep predicate: unreaped txhub shares whose link is done/expired
CREATE INDEX IF NOT EXISTS idx_links_txhub_reap   ON links (status, expires_at)
    WHERE txhub_backed AND share_reaped_at IS NULL;

-- upload_sessions: one-hour upload tokens issued by /action/upload/init,
-- verified by the datamover's auth_request before the upload streams in.
CREATE TABLE IF NOT EXISTS upload_sessions (
    id           BIGSERIAL   PRIMARY KEY,
    upload_token TEXT        UNIQUE NOT NULL,
    user_id      TEXT        NOT NULL,
    upload_path  TEXT        NOT NULL,
    status       TEXT        NOT NULL DEFAULT 'active',      -- active | expired
    expires_at   TIMESTAMPTZ NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- audit_events: the immutable, append-only audit trail (DOC-211 v1.0 §3.3/§3.8).
-- Every auth / transfer / admin action and every denial is recorded here; the
-- app also mirrors each row to the structlog stream (the SIEM/ArcSight feed).
-- The service NEVER updates or deletes a row — the triggers below enforce that
-- even against the app's own DB role.
CREATE TABLE IF NOT EXISTS audit_events (
    id          BIGSERIAL   PRIMARY KEY,
    ts          TIMESTAMPTZ NOT NULL DEFAULT now(),
    event_type  TEXT        NOT NULL,               -- login | link.create | file.download | ...
    category    TEXT        NOT NULL,               -- auth | access | transfer | admin
    outcome     TEXT        NOT NULL,               -- success | denied | error
    actor       TEXT,                               -- user_id UPN; NULL for pre-auth events
    actor_roles TEXT[]      NOT NULL DEFAULT '{}',
    source      TEXT,                               -- internal | external | system
    ip          TEXT,                               -- real client IP (X-Forwarded-For aware)
    target      TEXT,                               -- file path / resource identifier
    target_type TEXT,                               -- file | link | request | upload | session
    target_id   BIGINT,                             -- links.id / requests.id / ... (not FK-enforced)
    detail      JSONB       NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS idx_audit_ts         ON audit_events (ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_actor      ON audit_events (actor);
CREATE INDEX IF NOT EXISTS idx_audit_event_type ON audit_events (event_type);
CREATE INDEX IF NOT EXISTS idx_audit_target     ON audit_events (target_type, target_id);

-- Append-only enforcement: reject any attempt to mutate history.
CREATE OR REPLACE FUNCTION audit_events_immutable() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'audit_events is append-only (% is not permitted)', TG_OP;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_events_no_update_delete ON audit_events;
CREATE TRIGGER trg_audit_events_no_update_delete
    BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_events_immutable();

DROP TRIGGER IF EXISTS trg_audit_events_no_truncate ON audit_events;
CREATE TRIGGER trg_audit_events_no_truncate
    BEFORE TRUNCATE ON audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION audit_events_immutable();
