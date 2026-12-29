// Regenerates docs/media/*.png from the real app, so the README never shows an old interface.
//
//   1. npm run build:web, then start an empty dev server (delete apps/server/.data first): npm run dev:server
//   2. npm run screenshots        (KEYVAULT_URL and PW_CHANNEL work as in the browser tests)
//
// A small fictional team is created through the API with the same crypto package the app uses, then the
// pages are opened in a browser at 1440x900, two pixels per point.
import { chromium, type Page } from '@playwright/test';
import {
  b64, createAccount, createServiceToken, encryptKeyring, encryptSecret, generateEnvironmentKey, newId, parseServiceToken, wrapEnvKeyForMember, type EnvRef,
} from '../packages/crypto/src/index';

const BASE = process.env.KEYVAULT_URL ?? 'http://localhost:8080';
const DOMAIN = process.env.DEMO_DOMAIN ?? 'harbour.example'; // change it to seed the same server twice
const OUT = 'docs/media';
const PASSWORD = 'seven quiet harbour lanterns';

async function call(method: string, path: string, body?: unknown, headers: Record<string, string> = {}) {
  const res = await fetch(BASE + path, {
    method, headers: { 'Content-Type': 'application/json', 'X-KV-Request': '1', Origin: BASE, ...headers }, body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  if (!res.ok) {
    const hint = res.status === 409 ? '\nStart from an empty dev server: stop it, delete apps/server/.data and start it again.' : '';
    throw new Error(`${method} ${path}: ${res.status} ${text}${hint}`);
  }
  return { json: text ? JSON.parse(text) : null, cookie: res.headers.get('set-cookie')?.split(';')[0] ?? '' };
}

// ------------------------------------------------------------------ people

async function person(name: string) {
  const email = `${name.split(' ')[0]!.toLowerCase()}@${DOMAIN}`;
  const { request, unlocked } = await createAccount(email, PASSWORD);
  const { json, cookie } = await call('POST', '/api/auth/register', { ...request, displayName: name });
  return {
    id: json.session.user.id as string, name, email, account: unlocked, publicKey: b64.encode(unlocked.identity.publicKey),
    api: (method: string, path: string, body?: unknown) => call(method, path, body, { Cookie: cookie }).then((r) => r.json),
  };
}
type Person = Awaited<ReturnType<typeof person>>;

// ---------------------------------------------------------------- projects

interface Env { id: string; name: string; slug: string; key: Uint8Array; ref: EnvRef }

async function project(owner: Person, name: string, description: string): Promise<{ id: string; envs: Record<string, Env> }> {
  const id = newId();
  const envs = ['Development', 'Staging', 'Production'].map((n): Env => {
    const environmentId = newId();
    return { id: environmentId, name: n, slug: n.toLowerCase(), key: generateEnvironmentKey(), ref: { projectId: id, environmentId } };
  });
  await owner.api('POST', '/api/projects', {
    id, name, description,
    environments: envs.map((e) => ({ id: e.id, name: e.name, slug: e.slug, wrappedKey: wrapEnvKeyForMember(owner.account.identity, e.key, owner.publicKey, e.ref, 1) })),
  });
  return { id, envs: Object.fromEntries(envs.map((e) => [e.slug, e])) };
}

async function addSecrets(who: Person, env: Env, secrets: Record<string, string | [string, string]>) {
  const ids: Record<string, string> = {};
  await who.api('POST', `/api/environments/${env.id}/secrets`, {
    secrets: Object.entries(secrets).map(([name, v]) => {
      const [value, comment] = Array.isArray(v) ? v : [v, undefined];
      const id = (ids[name] = newId());
      return { id, ...encryptSecret(env.key, env.ref, id, { name, value, comment }, 1), keyVersion: 1 };
    }),
  });
  return ids;
}

const addMember = (owner: Person, projectId: string, who: Person, role: string, envs: Env[]) => owner.api('POST', `/api/projects/${projectId}/members`, {
  userId: who.id, role, grants: envs.map((e) => ({ environmentId: e.id, wrappedKey: wrapEnvKeyForMember(owner.account.identity, e.key, who.publicKey, e.ref, 1) })),
});

async function addToken(who: Person, env: Env, name: string, expiresInDays: number | null, use: boolean) {
  const t = createServiceToken(env.key, env.ref);
  await who.api('POST', `/api/environments/${env.id}/tokens`, { tokenId: t.tokenId, name, verifier: t.verifier, wrappedEnvKey: t.wrappedEnvKey, keyVersion: 1, expiresInDays });
  if (!use) return;
  const { tokenId, authSecret } = parseServiceToken(t.token);
  await call('GET', '/api/v1/service/secrets', undefined, { Authorization: `KV-Service-Token ${tokenId}.${authSecret}` });
}

async function seed() {
  const mara = await person('Mara Lindqvist');
  const [tomas, priya, jonah, wen, idris, sofia] = await Promise.all(['Tomas Okafor', 'Priya Raman', 'Jonah Reed', 'Wen Zhao', 'Idris Bello', 'Sofia Costa'].map(person)) as [Person, Person, Person, Person, Person, Person];

  // Mara has compared everyone's seal with them, so they show as verified.
  const keyring = Object.fromEntries([tomas, priya, jonah, wen, idris, sofia].map((p) => [p.id, p.publicKey]));
  await mara.api('PUT', '/api/account/keyring', { keyring: encryptKeyring(mara.account.accountKey, keyring) });

  await project(mara, 'web-storefront', 'Customer-facing shop');
  await project(mara, 'ingest-worker', 'Reads supplier feeds every hour');
  const { id, envs } = await project(mara, 'payments-api', 'Card payments and refunds');
  const dev = envs.development!;
  const staging = envs.staging!;
  const prod = envs.production!;

  // Fake values, split where a leak scanner would otherwise take them for real keys.
  const live = `sk_${'live'}_51Harbour0000Fake0000Demo`;
  const url = 'postgres://${DB_USER}@${DB_HOST}:${DB_PORT}/payments';
  await addSecrets(mara, dev, {
    DB_HOST: 'db.dev.internal', DB_PORT: '5432', DB_USER: 'payments', DATABASE_URL: [url, 'Built from the three above'],
    REDIS_URL: 'redis://cache.dev.internal:6379', SESSION_SECRET: 'q7Hd0PzN4vXk2LmT9sRb', STRIPE_SECRET_KEY: live, WEBHOOK_RETRY_LIMIT: '5', FEATURE_REFUNDS_V2: 'on',
  });
  await addSecrets(mara, staging, {
    DB_HOST: 'db.staging.internal', DB_PORT: '5432', DB_USER: 'payments', DATABASE_URL: url, REDIS_URL: 'redis://cache.staging.internal:6379',
    SESSION_SECRET: 'q7Hd0PzN4vXk2LmT9sRb', STRIPE_SECRET_KEY: `sk_${'test'}_51Harbour0000Fake0000Demo`, WEBHOOK_RETRY_LIMIT: '5',
  });
  const ids = await addSecrets(mara, prod, {
    DB_HOST: 'db.internal', DB_PORT: '5432', DB_USER: 'payments_rw', DATABASE_URL: url, REDIS_URL: 'redis://localhost:6379',
    SESSION_SECRET: 'mW3cJ8yQ1fUe6KaZ0tGn', STRIPE_SECRET_KEY: [live, 'Restricted to charges and refunds'], SENTRY_DSN: 'https://public@errors.internal/14',
  });

  await addMember(mara, id, tomas, 'ADMIN', [dev, staging, prod]);
  await addMember(mara, id, priya, 'DEVELOPER', [dev, staging, prod]);
  await addMember(mara, id, jonah, 'DEVELOPER', [dev, staging]);
  await addMember(mara, id, wen, 'DEVELOPER', [dev, staging]);
  await addMember(mara, id, idris, 'DEVELOPER', [dev]);
  await addMember(mara, id, sofia, 'VIEWER', [staging]);

  await addToken(mara, prod, 'deploy-production', 90, true);
  await addToken(tomas, prod, 'nightly-reconcile', null, true);
  await addToken(priya, staging, 'deploy-staging', 90, true);
  await addToken(wen, dev, 'preview-builds', 30, false);
  for (const [who, env] of [[tomas, prod], [priya, prod], [priya, staging], [jonah, dev], [jonah, staging], [wen, dev]] as const) await who.api('GET', `/api/environments/${env.id}/secrets`);

  // Production is protected, so Priya's edit waits for a review.
  const secretId = ids.REDIS_URL!;
  await priya.api('POST', `/api/environments/${prod.id}/change-requests`, {
    title: 'Point Redis at the new cache', keyVersion: 1,
    items: [{ op: 'UPDATE', secretId, expectedVersion: 1, ...encryptSecret(prod.key, prod.ref, secretId, { name: 'REDIS_URL', value: 'redis://cache.internal:6379' }, 2) }],
  });
  return { mara, projectId: id, jonah };
}

// ------------------------------------------------------------------ camera

async function open(email: string): Promise<Page> {
  const page = await (await browser.newContext({ baseURL: BASE, viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2, reducedMotion: 'reduce' })).newPage();
  await page.goto('/login');
  await page.getByLabel('Email').fill(email);
  await page.getByLabel('Master password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await page.getByRole('heading', { name: 'Projects' }).waitFor({ timeout: 30_000 });
  return page;
}

async function shoot(page: Page, name: string) {
  await page.evaluate(() => document.fonts.ready);
  await page.waitForTimeout(400);
  await page.screenshot({ path: `${OUT}/${name}.png` });
  console.log(`${OUT}/${name}.png`);
}

console.log(`Seeding ${BASE}`);
const { mara, projectId, jonah } = await seed();
const browser = await chromium.launch({ channel: process.env.PW_CHANNEL });
try {
  const visitor = await (await browser.newContext({ baseURL: BASE, viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2, reducedMotion: 'reduce' })).newPage();
  await visitor.goto('/');
  await shoot(visitor, 'landing');

  const page = await open(mara.email);
  await page.getByRole('link', { name: 'payments-api' }).first().click();
  const section = (name: string) => page.getByRole('navigation', { name: 'Project sections' }).getByRole('link', { name }).click();
  await page.getByRole('button', { name: 'Reveal DATABASE_URL' }).click();
  await shoot(page, 'secrets');
  await section('Compare');
  await page.getByText(/missing somewhere/).waitFor();
  await shoot(page, 'compare');
  await section('Health');
  await page.getByText(/found in Development/).waitFor();
  await shoot(page, 'health');
  await section('Access map');
  await page.getByLabel('Show', { exact: true }).selectOption({ label: jonah.name });
  await page.getByRole('button', { name: /^Plan for/ }).waitFor();
  await shoot(page, 'access-map');
  await page.getByRole('button', { name: /^Plan for/ }).click();
  await page.getByText('WEBHOOK_RETRY_LIMIT').first().waitFor();
  await shoot(page, 'offboarding');

  await section('Tripwires');
  for (const [name, placement] of [['Old laptop backup', 'the backup of the build laptop'], ['Wiki page', 'the deploy notes in the team wiki']] as const) {
    await page.getByRole('button', { name: /^(Create a|New) tripwire$/ }).click();
    await page.getByLabel('Name', { exact: true }).fill(name);
    await page.getByLabel('Where you will plant it').fill(placement);
    await page.getByRole('dialog').getByRole('button', { name: 'Create tripwire' }).click();
    const decoy = parseServiceToken((await page.getByTestId('tripwire-token').textContent())!);
    await page.getByRole('button', { name: "I've copied it" }).click();
    if (name === 'Wiki page') continue;
    await call('GET', '/api/v1/service/secrets', undefined, { Authorization: `KV-Service-Token ${decoy.tokenId}.${decoy.authSecret}`, 'User-Agent': 'curl/8.7.1' });
  }
  await page.reload();
  await page.getByLabel('Master password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Unlock', exact: true }).click();
  await page.getByRole('article', { name: 'Old laptop backup' }).waitFor({ timeout: 30_000 });
  await shoot(page, 'tripwires');

  await page.getByRole('link', { name: 'Account & security' }).click();
  await page.getByRole('button', { name: 'Choose guardians' }).click();
  for (const name of ['tomas', 'priya', 'wen']) await page.getByRole('dialog').getByRole('checkbox', { name: new RegExp(`${name}@`) }).check();
  await shoot(page, 'guardians');
  await page.keyboard.press('Escape');

  await page.getByRole('link', { name: 'Projects' }).first().click();
  await page.getByRole('link', { name: 'payments-api' }).first().click();
  await page.getByText('DATABASE_URL').first().waitFor();
  await page.keyboard.press('Control+k');
  await page.getByLabel('Search', { exact: true }).fill('payments');
  await shoot(page, 'command-palette');
} finally {
  await browser.close();
}
console.log(`Done. Demo login: ${mara.email} / ${PASSWORD} (project ${projectId})`);
