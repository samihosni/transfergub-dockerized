# TransferHUB end-to-end tests (Playwright)

Browser-driven e2e that has **multiple real directory users — internal curators and external
partners — live and interacting at once** through both portals against the running docker stack.

## What it covers

| Spec | Actors | Flow |
|------|--------|------|
| `00-auth` | bouchmel, 3puser | both roles sign in via Keycloak SSO and reach their portals |
| `01-share-recipiency` | bouchmel + 3puser + saabuser | a published share reaches its recipients **only** (Saab partner is blind to a Thales share) |
| `02-change-request` | bouchmel + 3puser + pieles | partner submits a change request → VCC reviews the pre-filled editor → marks approved → partner sees "approved" |
| `03-gated-upload` | bouchmel + 3puser | partner uploads to an R/W share → quarantine/scan → curator approves in the queue → file appears in the share |
| `04-role-gating` | 3puser, bouchmel | 3P refused on the internal portal; internal user refused on the external portal |
| `05-connect-auth` | bouchmel + 3puser | partner reveals a **shared** secret and self-generates a **per-user** secret via the Connect modal |
| `06-download-activity` | bouchmel + 3puser | partner downloads a file (served setuid) → both portals' audit trails reflect it |

Each user is its own browser context signed in as a real LDAP user (see `fixtures/users.js`:
internal `bouchmel`/`pieles`/`elhosni`, external partners across 7 `grp-3pp-*` groups). Deterministic
setup (creating/publishing shares) uses the authenticated API in `fixtures/auth.js`; everything the
tests *assert* happens through the UI.

## Prerequisites

1. The docker stack up and healthy (`docker compose -f docker/docker-compose.yml up -d`), reachable at
   `https://localhost:9443` (internal) and `https://localhost:9444` (external). Give Keycloak/LDAP a
   moment to warm up after a fresh `down -v` reseed.
2. Google Chrome installed (the config uses `channel: 'chrome'`, so no browser download).

## Run

```bash
cd docker/e2e
npm install
npx playwright test                 # headless, serial (shared backend state)
npx playwright test --headed        # watch the users interact
npx playwright test tests/02-change-request.spec.js   # a single journey
npx playwright show-report          # HTML report + traces of the last run
```

Tests run **serially** (`workers: 1`) because they share one backend; failures capture a screenshot +
trace under `test-results/`. Shares/requests created by a run accumulate in the dev DB — reset with
`docker compose ... down -v` when you want a clean slate.

## Adding a journey

Import the fixture, grab one or more `actor(username)`s, and drive their `.page`:

```js
const { test, expect, seedShare } = require('../fixtures/auth');
test('...', async ({ actor }) => {
  const curator = await actor('bouchmel');
  const partner = await actor('3puser');
  await seedShare(curator.context, { name: `X ${Date.now()}`, group: 'grp-3pp-thales', https: 'sssd' });
  await partner.page.click('#nav-shared');
  // ...assert through the UI
});
```
