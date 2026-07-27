const { test, expect } = require('../fixtures/auth');

// A curator creates a share entirely through the New-share modal (name, volume, recipient group),
// it lands in the Shares list, and the two-pane editor opens on it.
test('a curator creates a share via the UI and opens its editor', async ({ actor }) => {
  const curator = await actor('bouchmel');
  const name = `E2E Created ${Date.now()}`;

  await curator.page.click('#nav-shares');
  await curator.page.click('#btn-new-share');
  await expect(curator.page.locator('#nsn-submit')).toBeVisible();
  await curator.page.fill('#nsn-name', name);
  await curator.page.selectOption('#nsn-vol', { label: 'fz21' }).catch(async () => {
    await curator.page.selectOption('#nsn-vol', { index: 1 });
  });
  // Recipients tab is default — pick the Thales partner group from the shuttle
  await curator.page.click('#nsn-recip [data-side="avail"][data-k="group"] .sh-shut-row[data-n="grp-3pp-thales"]');
  await expect(curator.page.locator('#nsn-recip [data-side="sel"][data-k="group"]')).toContainText('grp-3pp-thales');
  await curator.page.click('#nsn-submit');
  await expect(curator.page.locator('#toast')).toContainText(/created/i);

  // It appears in the Shares list
  const row = curator.page.locator('.shl-row', { hasText: name });
  await expect(row).toBeVisible({ timeout: 15000 });

  // Open the editor — the two-pane explorer renders
  await row.getByRole('button', { name: /manage/i }).click();
  await expect(curator.page.locator('#se-llist')).toBeVisible({ timeout: 10000 });
  await expect(curator.page.locator('#se-rlist')).toBeVisible();
  await expect(curator.page.locator('.sh-tab', { hasText: /recipients/i })).toBeVisible();
});
