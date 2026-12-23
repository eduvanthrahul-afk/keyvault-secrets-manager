import { expect, test, type Page, type Route } from '@playwright/test';
import { b64, context, generateEnvironmentKey, generateKeyPair, seal, wrapEnvKeyForMember } from '../../packages/crypto/src/index';

// These tests play the attacker: they rewrite API responses the way a compromised server could.

const PASSWORD = 'analytical engine notes 1843';
const PROJECT = /\/api\/projects\/[0-9a-f-]{36}$/;
const SECRETS = /\/api\/environments\/[0-9a-f-]{36}\/secrets$/;

async function newProject(page: Page) {
  await page.goto('/register');
  await page.getByLabel('Name').fill('Ada');
  await page.getByLabel('Email').fill(`ada-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.com`);
  await page.getByLabel('Master password', { exact: true }).fill(PASSWORD);
  await page.getByLabel('Confirm master password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Create account' }).click();
  await page.getByLabel("I've stored my recovery key").check({ timeout: 30_000 });
  await page.getByRole('button', { name: 'Open my vault' }).click();
  await page.getByRole('button', { name: 'New project' }).first().click();
  await page.getByLabel('Project name').fill('engine');
  await page.getByRole('button', { name: 'Create project' }).click();
  await expect(page.getByRole('heading', { name: 'engine', exact: true })).toBeVisible();
}

async function unlockAgain(page: Page) {
  await page.reload();
  await page.getByLabel('Master password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Unlock', exact: true }).click();
}

async function setValue(page: Page, value: string) {
  await page.locator('#secret-value').fill(value);
  await page.getByRole('dialog').getByRole('button', { name: /Add secret|Save changes/ }).click();
  await expect(page.getByRole('dialog')).toBeHidden();
}

test('an old secret value replayed by the server is refused', async ({ page }) => {
  await newProject(page);
  await page.getByRole('button', { name: 'Add secret' }).first().click();
  await page.getByLabel('Name').fill('API_KEY');
  const firstList = page.waitForResponse((r) => SECRETS.test(r.url()) && r.request().method() === 'GET');
  await setValue(page, 'leaked-old-value');
  const v1 = await (await firstList).text();
  await expect(page.getByText('API_KEY', { exact: true })).toBeVisible();

  await page.getByRole('button', { name: 'Edit API_KEY' }).click();
  await setValue(page, 'fresh-value');
  await page.getByRole('button', { name: /Reveal all/ }).click();
  await expect(page.getByText('fresh-value')).toBeVisible();

  await page.route(SECRETS, (r) => (r.request().method() === 'GET' ? r.fulfill({ contentType: 'application/json', body: v1 }) : r.continue()));
  await unlockAgain(page);
  await expect(page.getByText(/sent an older version of 1 secret/)).toBeVisible();
  await page.getByRole('button', { name: /Reveal all/ }).click();
  await expect(page.getByText('leaked-old-value')).toHaveCount(0);

  // Relabelling the old value as the current version fails decryption instead.
  await page.unroute(SECRETS);
  const relabelled = JSON.parse(v1);
  relabelled.secrets[0].version = 2;
  await page.route(SECRETS, (r) => r.fulfill({ json: relabelled }));
  await unlockAgain(page);
  await expect(page.getByText(/failed integrity checks/)).toBeVisible();

  // After a real database restore the user can accept the older data.
  await page.unroute(SECRETS);
  await page.route(SECRETS, (r) => r.fulfill({ contentType: 'application/json', body: v1 }));
  await unlockAgain(page);
  await page.getByRole('button', { name: 'It was restored, accept' }).click();
  await page.getByRole('button', { name: /Reveal all/ }).click();
  await expect(page.getByText('leaked-old-value')).toBeVisible();
});

test('an environment key planted by the server is not used', async ({ page }) => {
  await newProject(page);
  const { publicKey } = await (await page.request.get('/api/auth/session')).json();
  const server = generateKeyPair();
  const planted = generateEnvironmentKey();

  await page.route(PROJECT, async (route: Route) => {
    if (route.request().method() !== 'GET') return route.continue();
    const res = await route.fetch();
    const body = await res.json();
    for (const e of body.environments) {
      e.wrappedKey = wrapEnvKeyForMember(server, planted, publicKey, { projectId: body.id, environmentId: e.id }, 1);
    }
    await route.fulfill({ response: res, json: body });
  });
  await unlockAgain(page);
  await expect(page.getByText(/Confirm who shared Development, Staging, Production with you/)).toBeVisible();
  await expect(page.getByText(/The sender isn't a member of this project/)).toBeVisible();
  await expect(page.getByRole('button', { name: 'Confirm and open' })).toBeDisabled();
  await expect(page.getByRole('button', { name: 'Add secret' })).toHaveCount(0);
});

test('access shared before senders were recorded needs one confirmation, then sticks', async ({ page }) => {
  await newProject(page);
  const { publicKey } = await (await page.request.get('/api/auth/session')).json();
  const key = generateEnvironmentKey();
  let old = true;

  await page.route(PROJECT, async (route: Route) => {
    if (!old || route.request().method() !== 'GET') return route.continue();
    const res = await route.fetch();
    const body = await res.json();
    for (const e of body.environments) e.wrappedKey = seal(b64.decode(publicKey), key, context('env-key', body.id, e.id));
    await route.fulfill({ response: res, json: body });
  });
  await unlockAgain(page);
  await expect(page.getByText(/Confirm your existing access to/)).toBeVisible();
  await page.getByLabel(/I used this project before/).check();
  old = false; // from here on the real server answers with what the browser stored
  await page.getByRole('button', { name: 'Confirm and open' }).click();
  await page.getByRole('button', { name: 'Add secret' }).first().click();
  await page.getByLabel('Name').fill('AFTER_UPGRADE');
  await setValue(page, 'works');
  await unlockAgain(page);
  await expect(page.getByText('AFTER_UPGRADE', { exact: true })).toBeVisible();
});

test('a member whose key changes after verification cannot be given access', async ({ page, browser }) => {
  const other = await (await browser.newContext()).newPage();
  await newProject(other);
  const bob = (await (await other.request.get('/api/auth/session')).json()).user;
  await newProject(page);
  await page.getByRole('link', { name: 'Members' }).click();
  await page.getByRole('button', { name: 'Add member' }).click();
  await page.getByLabel('Email').fill(bob.email);
  await page.getByRole('button', { name: 'Find account' }).click();
  await page.getByLabel(/I've confirmed this fingerprint/).check();
  await page.getByRole('button', { name: /^Add Ada/ }).click();
  const row = page.locator('.member', { hasText: bob.email });
  await expect(row.getByText('Verified')).toBeVisible();

  const evil = b64.encode(generateKeyPair().publicKey);
  await page.route(PROJECT, async (route: Route) => {
    if (route.request().method() !== 'GET') return route.continue();
    const res = await route.fetch();
    const body = await res.json();
    body.members.find((m: { userId: string }) => m.userId === bob.id).publicKey = evil;
    await route.fulfill({ response: res, json: body });
  });
  await unlockAgain(page);
  await expect(row.getByText('Key changed')).toBeVisible();
  await row.getByRole('button', { name: /Production/ }).click();
  await expect(page.getByRole('dialog').getByText(/different from the one you verified/)).toBeVisible();
  await expect(page.getByRole('button', { name: 'Verify and grant' })).toBeDisabled();
  await page.getByRole('button', { name: 'Cancel' }).click();

  // key rotation must leave them out as well
  await page.getByRole('link', { name: 'Environments' }).click();
  await page.getByRole('button', { name: 'Rotate key' }).first().click();
  await expect(page.getByRole('dialog').getByLabel(new RegExp(bob.email))).toBeDisabled();
  await expect(page.getByRole('dialog').getByLabel(new RegExp(bob.email))).not.toBeChecked();
});

test('rotating a key keeps secrets, history and restore working', async ({ page }) => {
  await newProject(page);
  await page.getByRole('button', { name: 'Add secret' }).first().click();
  await page.getByLabel('Name').fill('TOKEN');
  await setValue(page, 'one');
  await page.getByRole('button', { name: 'Edit TOKEN' }).click();
  await setValue(page, 'two');
  await page.getByRole('link', { name: 'Environments' }).click();
  await page.getByRole('button', { name: 'Rotate key' }).first().click();
  await page.getByRole('dialog').getByRole('button', { name: 'Rotate key' }).click();
  await expect(page.getByText(/Rotated to key v2/)).toBeVisible();

  await page.getByRole('link', { name: 'Secrets', exact: true }).click();
  await page.getByRole('button', { name: /History of TOKEN/ }).click();
  await page.getByRole('button', { name: 'Restore' }).click();
  await expect(page.getByText('Restored version 1')).toBeVisible();
  await page.getByRole('button', { name: /Reveal all/ }).click();
  await expect(page.locator('td').getByText('one', { exact: true })).toBeVisible();
  await expect(page.getByText(/integrity|older version/)).toHaveCount(0);
});
