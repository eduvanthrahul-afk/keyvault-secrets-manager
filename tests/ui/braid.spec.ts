import { expect, test, type Page, type Route } from '@playwright/test';
import {
  b64, createAccount, createOfflinePhrase, encrypt, context, deriveLoginKeys, encryptSecret, generateEnvironmentKey, isBraidPublicKey, newId, unlockAccount, wrapEnvKeyForMember,
} from '../../packages/crypto/src/index';
import { x25519 } from '@noble/curves/ed25519.js';

const PASSWORD = 'analytical engine notes 1843';
const PROJECT = /\/api\/projects\/[0-9a-f-]{36}$/;
const HEADERS = { 'X-KV-Request': '1' };
const newEmail = () => `kv-${Date.now()}-${Math.random().toString(36).slice(2, 7)}@example.com`;

async function register(page: Page, name: string) {
  const email = newEmail();
  await page.goto('/register');
  await page.getByLabel('Name').fill(name);
  await page.getByLabel('Email').fill(email);
  await page.getByLabel('Master password', { exact: true }).fill(PASSWORD);
  await page.getByLabel('Confirm master password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Create account' }).click();
  await page.getByLabel("I've stored my recovery key").check({ timeout: 30_000 });
  await page.getByRole('button', { name: 'Open my vault' }).click();
  return email;
}

async function unlockAgain(page: Page) {
  await page.reload();
  await page.getByLabel('Master password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Unlock', exact: true }).click();
}

test('an offline phrase keeps a member out until they are told it, and cannot be stripped', async ({ page, browser }) => {
  const other = await (await browser.newContext()).newPage();
  const bobEmail = await register(other, 'Bob');
  await register(page, 'Ada');
  const ada = await (await page.request.get('/api/auth/session')).json();
  expect(isBraidPublicKey(b64.decode(ada.publicKey))).toBe(true);

  await page.getByRole('button', { name: 'New project' }).first().click();
  await page.getByLabel('Project name').fill('braided');
  await page.getByRole('button', { name: 'Create project' }).click();
  await page.getByRole('button', { name: 'Add secret' }).first().click();
  await page.getByLabel('Name').fill('LONG_LIVED');
  await page.locator('#secret-value').fill('still-secret-in-2050');
  await page.getByRole('dialog').getByRole('button', { name: 'Add secret' }).click();
  await expect(page.getByRole('dialog')).toBeHidden();
  const url = page.url();

  // rotate Development with a phrase; it must be stored before the button works
  await page.getByRole('link', { name: 'Environments' }).click();
  await page.getByRole('button', { name: 'Rotate key' }).first().click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel(/Also require a phrase/).check();
  const phrase = (await dialog.getByTestId('offline-phrase').textContent())!;
  await expect(dialog.getByRole('button', { name: 'Rotate key' })).toBeDisabled();
  await dialog.getByLabel(/I've stored this phrase/).check();
  await dialog.getByRole('button', { name: 'Rotate key' }).click();
  await expect(page.getByText(/Rotated to key v2/)).toBeVisible();
  await expect(page.locator('td').getByText('Offline phrase')).toHaveCount(1);

  await page.getByRole('link', { name: 'Members' }).click();
  await page.getByRole('button', { name: 'Add member' }).click();
  await page.getByLabel('Email').fill(bobEmail);
  await page.getByRole('button', { name: 'Find account' }).click();
  await page.getByLabel(/I've confirmed this fingerprint/).check();
  await expect(page.getByRole('dialog').getByText(phrase)).toBeVisible();
  await page.getByRole('button', { name: /^Add Bob/ }).click();
  await expect(page.locator('.member', { hasText: bobEmail })).toBeVisible();

  // Bob holds every private key he needs and still cannot open it
  await other.goto(url);
  await unlockAgain(other);
  await other.getByLabel(/I've confirmed this fingerprint/).check();
  await other.getByRole('button', { name: 'Confirm and open' }).click();
  await expect(other.getByText(/Enter the offline phrase/)).toBeVisible();
  await expect(other.getByText('LONG_LIVED')).toHaveCount(0);
  await other.getByRole('textbox', { name: 'Offline phrase' }).fill(createOfflinePhrase());
  await other.getByRole('button', { name: /^Open/ }).click();
  await expect(other.getByText(/for a different project/)).toBeVisible();
  await other.getByRole('textbox', { name: 'Offline phrase' }).fill(phrase.toLowerCase());
  await other.getByRole('button', { name: /^Open/ }).click();
  await expect(other.getByText('LONG_LIVED', { exact: true })).toBeVisible();

  // remembered on the next visit, and never sent to the server in the clear
  let leaked = false;
  other.on('request', (r) => { if (r.postData()?.toUpperCase().includes(phrase)) leaked = true; });
  await unlockAgain(other);
  await expect(other.getByText('LONG_LIVED', { exact: true })).toBeVisible();
  expect(leaked).toBe(false);

  // Worst case: whoever runs the server can forge a perfect grant from Ada herself, but does not know the phrase.
  const { bundle, keys } = await forgeableAccount(page);
  expect(bundle).toBeTruthy();
  await page.route(PROJECT, async (route: Route) => {
    if (route.request().method() !== 'GET') return route.continue();
    const res = await route.fetch();
    const body = await res.json();
    const dev = body.environments[0];
    dev.wrappedKey = wrapEnvKeyForMember(keys, generateEnvironmentKey(), bundle.publicKey, { projectId: body.id, environmentId: dev.id }, dev.grantKeyVersion);
    await route.fulfill({ response: res, json: body });
  });
  await unlockAgain(page);
  await expect(page.getByText(/missing its offline phrase/)).toBeVisible();
});

/** Ada's own identity, opened the way her browser does it: stands in for an attacker who has broken all public-key maths. */
async function forgeableAccount(page: Page) {
  const bundle = await (await page.request.get('/api/auth/session')).json();
  const { kek } = await deriveLoginKeys(PASSWORD, bundle.salt, bundle.kdf);
  return { bundle, keys: unlockAccount(kek, bundle).identity };
}

test('an account from before v3 is upgraded at the next sign-in and keeps its secrets', async ({ page }) => {
  const email = newEmail();
  const reg = await createAccount(email, PASSWORD);
  // Rewind the account to what v2 stored: a bare X25519 identity.
  const privateKey = x25519.utils.randomSecretKey();
  const classic = { privateKey, publicKey: x25519.getPublicKey(privateKey) };
  const publicKey = b64.encode(classic.publicKey);
  await page.request.post('/api/auth/register', { headers: HEADERS, data: {
    ...reg.request, displayName: 'Veteran', publicKey, protectedPrivateKey: encrypt(reg.unlocked.accountKey, privateKey, context('identity', 'x25519-private')),
  } });
  const ref = { projectId: newId(), environmentId: newId() };
  const key = generateEnvironmentKey();
  const wrappedKey = wrapEnvKeyForMember(classic, key, publicKey, ref, 1);
  expect(wrappedKey.startsWith('kv2s.')).toBe(true);
  expect((await page.request.post('/api/projects', { headers: HEADERS, data: { id: ref.projectId, name: 'legacy', description: '', environments: [{ id: ref.environmentId, name: 'Production', slug: 'production', wrappedKey }] } })).ok()).toBe(true);
  const id = newId();
  expect((await page.request.post(`/api/environments/${ref.environmentId}/secrets`, { headers: HEADERS, data: { secrets: [{ id, keyVersion: 1, ...encryptSecret(key, ref, id, { name: 'OLD_SECRET', value: 'kept' }, 1) }] } })).ok()).toBe(true);

  const upgraded = page.waitForResponse((r) => r.url().endsWith('/api/account/identity') && r.status() === 204);
  await page.goto(`/app/p/${ref.projectId}/secrets`);
  await page.getByLabel('Master password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Unlock', exact: true }).click();
  await upgraded;
  await expect(page.getByText('OLD_SECRET', { exact: true })).toBeVisible();

  const now = await (await page.request.get('/api/auth/session')).json();
  expect(isBraidPublicKey(b64.decode(now.publicKey))).toBe(true);
  const project = await (await page.request.get(`/api/projects/${ref.projectId}`)).json();
  expect(project.environments[0].wrappedKey.startsWith('kv3s.')).toBe(true);
  await unlockAgain(page);
  await expect(page.getByText('OLD_SECRET', { exact: true })).toBeVisible();
  await expect(page.getByText(/Confirm/)).toHaveCount(0);
});
