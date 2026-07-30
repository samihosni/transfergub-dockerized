// Auth + seed helpers. Each "actor" is its own browser context signed in as a real directory user,
// so a test can have several internal and external users live and interacting at once.
const base = require('@playwright/test');
const { USERS, PORTAL, PASSWORD } = require('./users');

// ── Keycloak SSO sign-in on the user's portal ──────────────────────────────
async function ssoLogin(page, username) {
  const u = USERS[username];
  if (!u) throw new Error('unknown user: ' + username);
  await page.goto(PORTAL[u.portal] + '/action/oauth/login', { waitUntil: 'domcontentloaded' });
  await page.waitForSelector('#username', { timeout: 20000 });
  await page.fill('#username', username);
  await page.fill('#password', PASSWORD);
  await Promise.all([page.waitForLoadState('networkidle').catch(() => {}), page.click('#kc-login')]);
  return u;
}

// Sign in AND confirm the portal shell rendered (throws if the role was refused).
async function loginConfirmed(page, username) {
  const u = await ssoLogin(page, username);
  await page.waitForSelector(u.portal === 'internal' ? '#nav-shares' : '#nav-shared', { timeout: 20000 });
  return u;
}

// ── Authenticated API (for deterministic setup that isn't the thing under test) ──
async function csrfOf(context) {
  const c = (await context.cookies()).find(x => x.name === 'fex_csrf');
  return c ? c.value : '';
}

// POST an x-www-form-urlencoded body; `pairs` is an array of [key, value] so fields can repeat
// (recipient_groups, paths, …).
async function apiPost(context, portal, path, pairs) {
  const body = new URLSearchParams();
  body.append('csrf_token', await csrfOf(context));
  for (const [k, v] of pairs) body.append(k, String(v));
  return context.request.post(PORTAL[portal] + path, {
    data: body.toString(),
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
  });
}

const jid = async (res) => { const j = await res.json().catch(() => ({})); return j.id ?? j.share_id ?? null; };

// Shares target ORGANISATIONS now. Specs still express intent as a directory group CN (e.g.
// 'grp-3pp-thales'); resolve it to the seeded org that bundles that group. Cached per run.
let _orgCache = null;
async function _orgs(context) {
  if (_orgCache) return _orgCache;
  const res = await context.request.get(PORTAL.internal + '/api/orgs');
  _orgCache = (await res.json().catch(() => ({ orgs: [] }))).orgs || [];
  return _orgCache;
}
// Whether the share change-request/approval feature is on (FEX_SHARE_REQUESTS_ENABLED). Specs that
// exercise it skip themselves when it's disabled.
async function shareRequestsEnabled(context) {
  const r = await context.request.get(PORTAL.internal + '/api/files');
  return !!(await r.json().catch(() => ({}))).share_requests_enabled;
}
async function orgIdForGroup(context, group) {
  const o = (await _orgs(context)).find(x => (x.groups || []).includes(group));
  if (!o) throw new Error(`no organisation bundles group ${group} — seed one in 03-organizations.sql`);
  return o.id;
}
// Build the recipient_orgs pair for a share create: explicit opts.orgs (ids) wins, else resolve the
// group CN to its org.
async function _recipPair(context, opts) {
  if (opts.orgs && opts.orgs.length) return ['recipient_orgs', opts.orgs.join(',')];
  if (opts.group) return ['recipient_orgs', String(await orgIdForGroup(context, opts.group))];
  return null;
}

// Create → add files → publish a txhub share (as an internal curator context). Returns {id,name,token}.
async function seedShare(curatorContext, opts) {
  const {
    name, volume = '/fz21',
    webdav = 'sssd', webdavScope = null, https = 'off', accessMode = 'ro',
    files = ['/mnt/remote_tmp/public/readme.txt'], ttlH = 168,
  } = opts;
  const pairs = [['name', name], ['volume', volume], ['webdav_auth_mode', webdav], ['https_auth_mode', https]];
  if (webdavScope) pairs.push(['webdav_pw_scope', webdavScope]);
  if (accessMode === 'rw') pairs.push(['access_mode', 'rw']);
  const recip = await _recipPair(curatorContext, opts);
  if (recip) pairs.push(recip);
  const created = await apiPost(curatorContext, 'internal', '/action/share/new', pairs);
  if (!created.ok()) throw new Error('seedShare create failed: ' + created.status() + ' ' + (await created.text()).slice(0, 200));
  const id = await jid(created);
  for (const f of files) await apiPost(curatorContext, 'internal', `/action/share/${id}/add`, [['paths', f]]);
  const pub = await apiPost(curatorContext, 'internal', `/action/share/${id}/send`, [['ttl_h', ttlH]]);
  const pj = await pub.json().catch(() => ({}));
  return { id, name, token: pj.token || null };
}

// Create a share only (no files, no publish) — a draft to drive the editor/publish UI against.
async function createShare(curatorContext, opts) {
  const { name, volume = '/fz21', webdav = 'sssd', webdavScope = null, https = 'off', accessMode = 'ro' } = opts;
  const pairs = [['name', name], ['volume', volume], ['webdav_auth_mode', webdav], ['https_auth_mode', https]];
  if (webdavScope) pairs.push(['webdav_pw_scope', webdavScope]);
  if (accessMode === 'rw') pairs.push(['access_mode', 'rw']);
  const recip = await _recipPair(curatorContext, opts);
  if (recip) pairs.push(recip);
  const res = await apiPost(curatorContext, 'internal', '/action/share/new', pairs);
  if (!res.ok()) throw new Error('createShare failed: ' + res.status() + ' ' + (await res.text()).slice(0, 200));
  return { id: await jid(res), name };
}

// ── The extended test: an `actor(username)` factory that returns a live, signed-in page ──
// Recording is opt-in (E2E_VIDEO=1). Because each actor is a MANUALLY-created context,
// Playwright's config-level `video` doesn't apply — we pass recordVideo here and, after the
// test, save each user's clip to a friendly name under test-results/videos/<test>__<user>.webm.
const RECORD = !!process.env.E2E_VIDEO;

const test = base.test.extend({
  actor: async ({ browser }, use) => {
    const opened = [];
    const make = async (username) => {
      const context = await browser.newContext({
        ignoreHTTPSErrors: true,
        ...(RECORD ? { recordVideo: { dir: 'test-results/videos', size: { width: 1440, height: 900 } } } : {}),
      });
      const page = await context.newPage();
      opened.push({ context, page, username });
      // The app uses native confirm()/prompt() (e.g. "Mark request approved?"). Playwright dismisses
      // dialogs by default, which would silently cancel those actions — accept them instead.
      page.on('dialog', d => d.accept().catch(() => {}));
      await loginConfirmed(page, username);
      return { username, context, page };
    };
    await use(make);
    const slug = (base.test.info().titlePath.join(' ') || 'test').replace(/[^a-z0-9]+/gi, '-').replace(/^-|-$/g, '').slice(0, 60);
    const seen = {};
    for (const { context, page, username } of opened) {
      await context.close(); // finalizes the video
      if (RECORD && page.video()) {
        const n = (seen[username] = (seen[username] || 0) + 1);
        const name = `${slug}__${username}${n > 1 ? '-' + n : ''}.webm`;
        try { await page.video().saveAs('test-results/videos/' + name); } catch (e) {}
        try { await page.video().delete(); } catch (e) {}
      }
    }
  },
});

module.exports = { test, expect: base.expect, ssoLogin, loginConfirmed, seedShare, createShare, apiPost, csrfOf, shareRequestsEnabled, USERS, PORTAL };
