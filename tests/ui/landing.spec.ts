import { expect, test, type Page } from '@playwright/test';
import { decryptSecret } from '../../packages/crypto/src/index';

const field = (page: Page, name: string) => page.locator(`.demo-record [data-field="${name}"]`);
const result = (page: Page) => page.locator('.demo-result');

/** The key, ids and record the page offers so that anyone can check it. */
async function proof(page: Page) {
  if (!(await page.locator('.demo-proof').getAttribute('open'))) await page.getByText('Check it yourself').click();
  return JSON.parse(await page.locator('.demo-proof pre').innerText());
}
const open = (p: Awaited<ReturnType<typeof proof>>, env: 'production' | 'staging' = 'production', record = p.record) =>
  decryptSecret(Uint8Array.from(Buffer.from(p.key, 'hex')), { projectId: p.projectId, environmentId: p.environmentIds[env] }, record.id, record);

test('the landing demo stores real ciphertext that opens outside the page', async ({ page }) => {
  const problems: string[] = [];
  page.on('pageerror', (e) => problems.push(e.message));
  page.on('console', (m) => { if (m.type() === 'error' && !/status of 401/.test(m.text())) problems.push(m.text()); });
  const requests: string[] = [];
  page.on('request', (r) => requests.push(`${r.url()} ${r.postData() ?? ''}`));

  await page.goto('/');
  await expect(field(page, 'value')).toContainText(/^kv2\./);
  const before = await field(page, 'value').innerText();
  await page.getByLabel('Value').fill('visitor secret 4711');
  await expect(field(page, 'value')).not.toHaveText(before);
  await expect(page.locator('.demo-record')).not.toContainText('visitor secret');

  // Decrypt with the test's own copy of the package: the page can't have made this up.
  const p = await proof(page);
  expect(p.record.valueCiphertext).toBe(await field(page, 'value').innerText());
  expect(open(p)).toMatchObject({ name: 'PAYMENTS_API_KEY', value: 'visitor secret 4711' });
  expect(() => open(p, 'staging')).toThrow(/Decryption failed/);

  expect(requests.filter((r) => /4711|visitor/.test(r))).toEqual([]);
  expect(problems).toEqual([]);
});

test('every way of cheating is refused, and the honest record opens', async ({ page }) => {
  await page.goto('/');
  await page.getByLabel('Value').fill('visitor secret 4711');
  const stored = await field(page, 'value').innerText();

  await page.getByRole('button', { name: 'Flip one bit' }).click();
  await expect(result(page)).toContainText('Decryption failed: wrong key, tampered data, or wrong context');
  const flipped = await field(page, 'value').innerText();
  expect([...flipped].filter((c, i) => c !== stored[i])).toHaveLength(1);
  const p = await proof(page);
  expect(() => open(p, 'production', { ...p.record, valueCiphertext: flipped })).toThrow(/Decryption failed/);

  await page.getByRole('button', { name: 'Move it to staging' }).click();
  await expect(field(page, 'environment')).toHaveText('staging');
  await expect(field(page, 'value')).toHaveText(stored);
  await expect(result(page)).toContainText('Decryption failed');

  await page.getByRole('button', { name: 'Pass off the old value as new' }).click();
  await expect(field(page, 'version')).toHaveText('2');
  await expect(result(page)).toContainText('Decryption failed');
  const old = { ...p.record, nameCiphertext: await field(page, 'name').innerText(), valueCiphertext: await field(page, 'value').innerText() };
  expect(() => open(p, 'production', { ...old, version: 2 })).toThrow(/Decryption failed/);
  expect(open(p, 'production', { ...old, version: 1 }).value).toBe('the-value-you-replaced'); // a genuine older version

  await page.getByRole('button', { name: 'Hand it back unchanged' }).click();
  await expect(result(page)).toContainText('PAYMENTS_API_KEY=visitor secret 4711');
  await expect(result(page)).not.toContainText('Decryption failed');
});

test('the landing page paints before any crypto or app code is fetched', async ({ page }) => {
  const scripts: string[] = [];
  page.on('request', (r) => { if (r.resourceType() === 'script') scripts.push(new URL(r.url()).pathname); });
  await page.addInitScript(() => { window.requestIdleCallback = () => 0; }); // the browser never becomes idle
  await page.goto('/');
  await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
  await expect(page.getByText('Making a key in this tab')).toBeVisible();
  expect(scripts).toHaveLength(1);
});

test('a page whose code is gone after a deploy says so instead of going blank', async ({ page }) => {
  await page.route(/\/assets\/(AuthPages|routes)-.*\.js$/, (r) => r.fulfill({ status: 404, body: '' }));
  await page.goto('/');
  await page.getByRole('link', { name: 'Sign in' }).first().click();
  // It reloads by itself once, then explains.
  await expect(page.getByRole('alert')).toContainText("This page couldn't be loaded");
  await page.unroute(/\/assets\/(AuthPages|routes)-.*\.js$/);
  await page.getByRole('button', { name: 'Reload' }).click();
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
});
