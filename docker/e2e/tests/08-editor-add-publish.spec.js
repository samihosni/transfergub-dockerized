const { test, expect, createShare } = require('../fixtures/auth');

// Full curator authoring through the UI: on a fresh draft share, add a file in the two-pane editor
// (with a live ACL pre-check verdict), Apply, then publish — and the partner receives the file.
test('curator adds a file in the editor, publishes, and the partner receives it', async ({ actor }) => {
  const curator = await actor('bouchmel');
  const partner = await actor('3puser');

  const name = `E2E Authored ${Date.now()}`;
  await createShare(curator.context, { name, group: 'grp-3pp-thales', https: 'sssd' });  // draft, no files

  // Open the editor
  await curator.page.click('#nav-shares');
  const row = curator.page.locator('.shl-row', { hasText: name });
  await expect(row).toBeVisible({ timeout: 15000 });
  await row.getByRole('button', { name: /manage/i }).click();
  await expect(curator.page.locator('#se-llist')).toBeVisible();

  // Navigate the left (volume) pane to a readable file
  const list = curator.page.locator('#se-llist');
  for (let i = 0; i < 5; i++) {
    if (await list.locator('.sh-row', { hasText: 'readme.txt' }).count()) break;
    const pub = list.locator('.sh-nm.nav', { hasText: 'public' });
    const nav = (await pub.count()) ? pub.first() : list.locator('.sh-nm.nav').first();
    if (!(await nav.count())) break;
    await nav.click();
    await curator.page.waitForTimeout(700);
  }
  const fileRow = list.locator('.sh-row', { hasText: 'readme.txt' });
  await expect(fileRow).toBeVisible({ timeout: 10000 });
  await fileRow.locator('.se-lcb').check();
  // live ACL pre-check verdict: readme is world-readable -> not "blocked"
  await expect(fileRow.locator('.se-vd')).not.toHaveClass(/blocked/, { timeout: 10000 });

  // Stage → and Apply
  await curator.page.click('#se-toadd');
  await expect(curator.page.locator('#se-apply')).toBeEnabled({ timeout: 10000 });
  await curator.page.click('#se-apply');
  await expect(curator.page.locator('#se-rlist')).toContainText('readme.txt', { timeout: 15000 });

  // Close editor and publish via the ⋯ menu
  await curator.page.locator('.sh-x, .modal-close').first().click();
  await curator.page.locator('.shl-row', { hasText: name }).locator('.shl-more').click();
  await curator.page.locator('.shl-menu-item[data-a="publish"]').click();
  await expect(curator.page.locator('#pub-go')).toBeVisible();
  await curator.page.click('#pub-go');
  await expect(curator.page.locator('#toast')).toBeVisible();

  // Partner receives the share and can see the file
  await partner.page.click('#nav-shared');
  const card = partner.page.locator('.xs-card', { hasText: name });
  await expect(card).toBeVisible({ timeout: 15000 });
  await card.getByRole('button', { name: /open/i }).first().click();
  await expect(partner.page.locator('#nb-list')).toContainText('readme.txt', { timeout: 15000 });
});
