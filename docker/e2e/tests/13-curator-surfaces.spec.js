const { test, expect, seedShare } = require('../fixtures/auth');

// The curator's own surfaces render with real content: the triage dashboard, the searchable Shares
// list, and the My Files explorer.
test('dashboard, shares search, and My Files render for a curator', async ({ actor }) => {
  const curator = await actor('bouchmel');
  const token = `Zebra${Date.now()}`;
  const name = `E2E ${token} share`;
  await seedShare(curator.context, { name, group: 'grp-3pp-thales', https: 'sssd' });

  // ── Dashboard: triage stat cards + panels ──
  await curator.page.click('#nav-dashboard');
  await expect(curator.page.locator('#dash-stats')).toContainText(/published|needs review|denials/i, { timeout: 15000 });
  await expect(curator.page.locator('.dash-panel').first()).toContainText(/published|denial/i);

  // ── Shares list: search narrows to the matching share, and a nonsense query shows the empty state ──
  await curator.page.click('#nav-shares');
  await expect(curator.page.locator('.shl-row').first()).toBeVisible({ timeout: 15000 });
  await curator.page.fill('#shl-search', token);
  await expect(curator.page.locator('.shl-row', { hasText: name })).toBeVisible();
  await curator.page.fill('#shl-search', 'zzz-no-such-share-zzz');
  await expect(curator.page.locator('#shl-groups .shl-empty')).toBeVisible({ timeout: 8000 });

  // ── My Files explorer renders ──
  await curator.page.click('#nav-datasets');
  await expect(curator.page.locator('#section-datasets')).toContainText('My Files');
  await expect(curator.page.locator('#section-datasets .fx-row, #section-datasets .sh-row').first()).toBeVisible({ timeout: 15000 });
});
