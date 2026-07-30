-- Organisations: named, flat bundles of directory groups. A VCC curator manages orgs; shares
-- target orgs (txhub_shares.recipient_orgs) instead of raw groups/users. Recipiency stays enforced
-- through the DERIVED recipient_groups cache on txhub_shares/links (re-materialized by the app when
-- an org's groups change), so the setuid broker and every recipiency check are unchanged.
-- Runs after 02-txhub-shares.sql. Idempotent (safe to re-apply).

CREATE TABLE IF NOT EXISTS organizations (
    id          BIGSERIAL   PRIMARY KEY,
    slug        TEXT        UNIQUE NOT NULL,        -- url/id-safe handle
    name        TEXT        NOT NULL,               -- human label
    created_by  TEXT        NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Flat, multi-membership: a group_cn may belong to several orgs.
CREATE TABLE IF NOT EXISTS organization_groups (
    org_id    BIGINT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    group_cn  TEXT   NOT NULL,                      -- bare IdP group CN (e.g. grp-3pp-thales)
    PRIMARY KEY (org_id, group_cn)
);
CREATE INDEX IF NOT EXISTS idx_org_groups_group ON organization_groups (group_cn);

-- Shares target organisations (the source of truth). recipient_groups stays as the derived,
-- materialized union of these orgs' current groups; recipient_users stays but is always empty.
ALTER TABLE txhub_shares ADD COLUMN IF NOT EXISTS recipient_orgs BIGINT[] NOT NULL DEFAULT '{}';

-- ── Demo organisations (fresh DB) ────────────────────────────────────────────
-- Mirrors the seeded partner groups (docker/openldap/ldif/02-groups.ldif). Idempotent via slug.
-- Per-partner orgs are 1:1 with a directory group (granular targeting + the cross-partner isolation
-- the recipiency model relies on). "Automotive Partners" is an umbrella that ALSO bundles the five
-- automotive groups (multi-membership: a group may live in several orgs). "HPE Internal" -> hpe-access.
INSERT INTO organizations (slug, name, created_by) VALUES
    ('thales',      'Thales',              'system'),
    ('saab',        'Saab',                'system'),
    ('bosch',       'Bosch',               'system'),
    ('continental', 'Continental',         'system'),
    ('zf',          'ZF',                  'system'),
    ('magna',       'Magna',               'system'),
    ('denso',       'Denso',               'system'),
    ('automotive',  'Automotive Partners', 'system'),
    ('hpe-internal','HPE Internal',        'system')
ON CONFLICT (slug) DO NOTHING;

INSERT INTO organization_groups (org_id, group_cn)
SELECT o.id, g.cn
FROM organizations o
JOIN (VALUES
    ('thales',       'grp-3pp-thales'),
    ('saab',         'grp-3pp-saab'),
    ('bosch',        'grp-3pp-bosch'),
    ('continental',  'grp-3pp-continental'),
    ('zf',           'grp-3pp-zf'),
    ('magna',        'grp-3pp-magna'),
    ('denso',        'grp-3pp-denso'),
    ('automotive',   'grp-3pp-bosch'),
    ('automotive',   'grp-3pp-continental'),
    ('automotive',   'grp-3pp-zf'),
    ('automotive',   'grp-3pp-magna'),
    ('automotive',   'grp-3pp-denso'),
    ('hpe-internal', 'hpe-access')
) AS g(oslug, cn) ON o.slug = g.oslug
ON CONFLICT (org_id, group_cn) DO NOTHING;
