// The seeded directory (LDAP): internal curators/approvers + external 3rd-party partners.
// Everyone signs in through Keycloak SSO with the demo password.
const PASSWORD = 'fexdemo';

const PORTAL = {
  internal: 'https://localhost:9443',   // VCC / ZA curator portal
  external: 'https://localhost:9444',   // 3rd-party partner portal
};

const USERS = {
  // ── Internal (hpe-access = VCC_USER, za-access = ZA_USER) ──
  bouchmel: { portal: 'internal', role: 'VCC' },
  pieles:   { portal: 'internal', role: 'VCC' },
  elhosni:  { portal: 'internal', role: 'ZA'  },
  // ── External 3rd-party partners (grp-3pp-<partner>), two per partner ──
  '3puser':   { portal: 'external', group: 'grp-3pp-thales' },
  amayer:     { portal: 'external', group: 'grp-3pp-thales' },
  saabuser:   { portal: 'external', group: 'grp-3pp-saab' },
  blindqvist: { portal: 'external', group: 'grp-3pp-saab' },
  cschmidt:   { portal: 'external', group: 'grp-3pp-bosch' },
  dweber:     { portal: 'external', group: 'grp-3pp-bosch' },
  mtanaka:    { portal: 'external', group: 'grp-3pp-denso' },
  nsato:      { portal: 'external', group: 'grp-3pp-denso' },
  efischer:   { portal: 'external', group: 'grp-3pp-continental' },
  gmeyer:     { portal: 'external', group: 'grp-3pp-continental' },
  hwagner:    { portal: 'external', group: 'grp-3pp-zf' },
  jbecker:    { portal: 'external', group: 'grp-3pp-zf' },
  khoffmann:  { portal: 'external', group: 'grp-3pp-magna' },
  lschulz:    { portal: 'external', group: 'grp-3pp-magna' },
};

module.exports = { USERS, PORTAL, PASSWORD };
