const { test, expect, apiPost, PORTAL } = require('../fixtures/auth');

// The Organisations menu is VCC-only: a curator sees the seeded orgs, creates a new one through the
// modal (name + a directory group), and it lands in the list. Shares target these orgs (covered by the
// recipiency specs + the smoke suite's dynamic-sweep section); here we exercise the management surface.
test('a VCC curator manages organisations through the Organisations menu', async ({ actor }) => {
  const curator = await actor('bouchmel');
  const name = `E2E Org ${Date.now()}`;

  // The menu is gated on the can_manage_orgs capability — visible for VCC.
  await expect(curator.page.locator('#nav-orgs')).toBeVisible({ timeout: 15000 });
  await curator.page.click('#nav-orgs');

  // Seeded organisations render in the grouped tables; the search + filter toolbar is present.
  const cards = curator.page.locator('#orgs-cards');
  await expect(cards).toContainText('Thales', { timeout: 10000 });
  await expect(cards).toContainText('Automotive Partners');
  await expect(curator.page.locator('#org-search')).toBeVisible();
  await expect(curator.page.locator('#org-filters')).toContainText('In use');
  // Search narrows the list to matching organisations.
  await curator.page.fill('#org-search', 'saab');
  await expect(cards).toContainText('Saab');
  await expect(cards).not.toContainText('Thales');
  await curator.page.fill('#org-search', '');

  // Create a new organisation via the modal: name + one directory group.
  await curator.page.click('#btn-new-org');
  await expect(curator.page.locator('#org-save')).toBeVisible();
  await curator.page.fill('#org-name', name);
  await curator.page.click('#org-groups [data-side="avail"][data-k="group"] .sh-shut-row[data-n="grp-3pp-saab"]');
  await expect(curator.page.locator('#org-groups [data-side="sel"][data-k="group"]')).toContainText('grp-3pp-saab');
  await curator.page.click('#org-save');
  await expect(curator.page.locator('#toast')).toContainText(/created/i);

  // It appears in the list (a row under the "Not yet used" section) with its group chip.
  await expect(curator.page.locator('#orgs-list')).toContainText(name, { timeout: 10000 });
  await expect(curator.page.locator('#orgs-list')).toContainText('grp-3pp-saab');

  // Clean up via the API (delete is allowed since no share targets it) and confirm it's gone.
  const orgs = (await (await curator.context.request.get(PORTAL.internal + '/api/orgs')).json()).orgs;
  const mine = orgs.find(o => o.name === name);
  expect(mine).toBeTruthy();
  const del = await apiPost(curator.context, 'internal', `/action/org/${mine.id}/delete`, []);
  expect(del.ok()).toBeTruthy();
  const after = (await (await curator.context.request.get(PORTAL.internal + '/api/orgs')).json()).orgs;
  expect(after.some(o => o.name === name)).toBeFalsy();
});
