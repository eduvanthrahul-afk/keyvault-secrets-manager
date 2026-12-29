import { readFileSync } from 'node:fs';
import { expect, test, type Browser, type Page } from '@playwright/test';
import { b64, generateKeyPair } from '../../packages/crypto/src/index';

const PASSWORD = 'analytical engine notes 1843';
const PROJECT = /\/api\/projects\/[0-9a-f-]{36}$/;

async function newUser(browser: Browser, name: string) {
  const page = await (await browser.newContext()).newPage();
  const email = `${name.toLowerCase()}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.com`;
  await page.goto('/register');
  await page.getByLabel('Name').fill(name);
  await page.getByLabel('Email').fill(email);
  await page.getByLabel('Master password', { exact: true }).fill(PASSWORD);
  await page.getByLabel('Confirm master password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Create account' }).click();
  await page.getByLabel("I've stored my recovery key").check({ timeout: 30_000 });
  await page.getByRole('button', { name: 'Open my vault' }).click();
  await expect(page.getByRole('heading', { name: 'Projects' })).toBeVisible();
  return { page, email };
}

async function importEnv(page: Page, env: string, text: string, count: number) {
  await page.getByRole('tab', { name: new RegExp(env) }).click();
  await page.getByRole('button', { name: 'Import .env' }).first().click();
  await page.getByLabel('.env contents').fill(text);
  await page.getByRole('button', { name: `Import ${count} secrets` }).click();
  await expect(page.getByRole('dialog')).toBeHidden();
}

const section = (page: Page, name: string) => page.getByRole('navigation', { name: 'Project sections' }).getByRole('link', { name }).click();
const pick = (page: Page, label: string) => page.getByLabel('Show', { exact: true }).selectOption({ label });
const detail = (page: Page) => page.locator('.access-detail');
const lines = (page: Page) => page.locator('.amap-line');

test('access follows keys, not roles, and offboarding lists what to replace', async ({ browser }) => {
  const { page } = await newUser(browser, 'Olive');
  const grace = await newUser(browser, 'Grace');
  await page.getByRole('button', { name: 'New project' }).first().click();
  await page.getByLabel('Project name').fill('reach');
  await page.getByRole('button', { name: 'Create project' }).click();
  await importEnv(page, 'Development', 'API_URL=https://api.dev\nAPI_KEY=dev-key-1\n', 2);
  await importEnv(page, 'Production', 'API_KEY=prod-key-1\nPROD_ONLY=yes\n', 2);

  // Grace is an admin by role, but only gets the Development key.
  await section(page, 'Members');
  await page.getByRole('button', { name: 'Add member' }).click();
  await page.getByLabel('Email').fill(grace.email);
  await page.getByRole('button', { name: 'Find account' }).click();
  await page.getByLabel(/I've confirmed this fingerprint/).check();
  await page.getByLabel('Role').selectOption('ADMIN');
  await page.getByRole('dialog').getByRole('button', { name: /Staging/ }).click();
  await page.getByRole('button', { name: /^Add Grace/ }).click();
  await expect(page.locator('.member', { hasText: grace.email })).toBeVisible();
  await section(page, 'Access tokens');
  await page.getByRole('button', { name: 'New access token' }).click();
  await page.getByLabel('Name').fill('ci-dev');
  await page.getByRole('button', { name: 'Create token' }).click();
  await page.getByRole('button', { name: "I've stored it" }).click();

  await section(page, 'Access map');
  // Olive holds 3 keys, Grace 1, the token 1.
  await expect(lines(page)).toHaveCount(5);
  await pick(page, 'Grace');
  await expect(page.locator('.amap-line.on')).toHaveCount(1);
  await expect(detail(page).locator('.reach li.on')).toHaveCount(1);
  await expect(detail(page).locator('.reach li.on')).toContainText('Development');
  await expect(detail(page)).toContainText('to open the rest they need someone who holds the key');

  // The other direction, and clicking the drawing itself.
  await page.locator('.amap-env', { hasText: 'Production' }).click();
  await expect(page.getByLabel('Show', { exact: true })).toHaveValue(/^e:/);
  await expect(detail(page)).toContainText('Olive');
  await expect(detail(page)).not.toContainText('Grace');

  // The table says the same thing.
  await page.getByText('Show as a table').click();
  const row = page.locator('.access-table tr', { hasText: 'Grace' });
  await expect(row.getByText('Can read')).toHaveCount(1);
  await expect(row.getByText('No key')).toHaveCount(2);

  await pick(page, 'Grace');
  await page.getByRole('button', { name: 'Plan for Grace leaving' }).click();
  await expect(page.getByText('They can read 2 secrets in Development.')).toBeVisible();
  await expect(page.getByLabel(/API_URL/)).toBeVisible();
  await expect(page.getByText('PROD_ONLY')).toHaveCount(0);
  await expect(page.getByLabel(/ci-dev/)).toBeVisible();
  await page.getByLabel(/API_KEY/).check();
  const download = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Export checklist' }).click();
  const file = await download;
  expect(file.suggestedFilename()).toBe('offboarding-grace.md');
  const text = readFileSync((await file.path())!, 'utf8');
  expect(text).toContain('- [x] API_KEY');
  expect(text).toContain('- [ ] API_URL');
  expect(text).toContain('- [ ] Rotate the key of Development');
  expect(text).not.toMatch(/dev-key-1|prod-key-1|PROD_ONLY|Rotate the key of Production/);
  await expect(page.getByRole('heading', { name: "What this can't show" })).toBeVisible();
});

test('the map stays readable with 50 members, on a phone too', async ({ browser }) => {
  const { page } = await newUser(browser, 'Olive');
  await page.route(PROJECT, async (route) => {
    if (route.request().method() !== 'GET') return route.continue();
    const res = await route.fetch();
    const body = await res.json();
    for (let i = 1; i < 50; i++) {
      body.members.push({ ...body.members[0], userId: crypto.randomUUID(), email: `m${i}@example.com`, displayName: `Member ${i}`, role: 'DEVELOPER',
        publicKey: b64.encode(generateKeyPair().publicKey), environmentIds: i % 2 ? [body.environments[0].id] : [] });
    }
    await route.fulfill({ response: res, json: body });
  });
  await page.getByRole('button', { name: 'New project' }).first().click();
  await page.getByLabel('Project name').fill('crowd');
  await page.getByRole('button', { name: 'Create project' }).click();
  await section(page, 'Access map');
  await expect(page.locator('.amap-row')).toHaveCount(50);
  await expect(lines(page)).toHaveCount(3 + 25);

  await page.setViewportSize({ width: 390, height: 844 });
  await expect.poll(() => page.locator('.amap > svg').evaluate((s) => s.getBoundingClientRect().width)).toBeLessThan(360);
  expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
  // Rows never overlap, and no label runs into the drawing.
  const { minGap, widest, left } = await page.evaluate(() => {
    const tops = [...document.querySelectorAll('.amap-row > rect')].map((r) => r.getBoundingClientRect());
    return {
      minGap: Math.min(...tops.slice(1).map((r, i) => r.top - tops[i]!.bottom)),
      widest: Math.max(...[...document.querySelectorAll('.amap-row text')].map((t) => t.getBoundingClientRect().right)),
      left: tops[0]!.right,
    };
  });
  expect(minGap).toBeGreaterThanOrEqual(0);
  expect(widest).toBeLessThanOrEqual(left);
  await page.getByLabel('Go to section').selectOption({ label: 'Members' });
  await expect(page.locator('.member')).toHaveCount(50);
});
