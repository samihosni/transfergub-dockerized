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
    file_path       TEXT        NOT NULL,
    file_path_hash  TEXT        NOT NULL,
    expires_at      TIMESTAMPTZ NOT NULL,
    dm_token        TEXT        UNIQUE NOT NULL,
    request_id      BIGINT      REFERENCES requests(id),
    status          TEXT        NOT NULL DEFAULT 'active',   -- active | expired | revoked
    usage_count     INTEGER     NOT NULL DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at      TIMESTAMPTZ,
    revoked_by      TEXT
);
CREATE INDEX IF NOT EXISTS idx_links_created_by ON links (created_by);
CREATE INDEX IF NOT EXISTS idx_links_request_id ON links (request_id);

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
