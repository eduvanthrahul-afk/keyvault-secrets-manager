import { expect, test, type Browser, type Page } from '@playwright/test';
import { fetchEnvironment } from '../../apps/cli/src/core';

const PASSWORD = 'analytical engine notes 1843';
const SHOTS = process.env.TRIPWIRE_SHOTS; // set to a folder to save screenshots

async function newUser(browser: Browser, name: string) {
  const context = await browser.newContext();
  const page = await context.newPage();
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

async function createProject(page: Page, name: string) {
  await page.getByRole('button', { name: 'New project' }).first().click();
  await page.getByLabel('Project name').fill(name);
  await page.getByRole('button', { name: 'Create project' }).click();
  await expect(page.getByRole('heading', { name, exact: true })).toBeVisible();
}

async function shoot(page: Page, name: string) {
  if (!SHOTS) return;
  for (const [mode, theme, width] of [['light', 'light', 1360], ['dark', 'dark', 1360], ['phone', 'light', 390]] as const) {
    await page.setViewportSize({ width, height: 860 });
    await page.evaluate((t) => { document.documentElement.dataset.theme = t; }, theme);
    await page.waitForTimeout(250);
    await page.screenshot({ path: `${SHOTS}/${name}-${mode}.png` });
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), `${name} ${mode} scrolls sideways`).toBe(true);
  }
  await page.setViewportSize({ width: 1360, height: 860 });
}

test('a stolen decoy token returns the fake secrets and raises the alarm', async ({ browser, baseURL }) => {
  const { page } = await newUser(browser, 'Ada');
  await createProject(page, 'Billing');
  await page.getByRole('link', { name: 'Tripwires' }).click();
  await expect(page.getByRole('heading', { name: 'Find out when someone steals your credentials' })).toBeVisible();
  await shoot(page, 'empty');

  // create: generated decoys, one of them edited
  await page.getByRole('button', { name: 'Create a tripwire' }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('Name', { exact: true }).fill('Old laptop backup');
  await dialog.getByLabel('Where you will plant it').fill('the backup of the build laptop');
  await expect(dialog.getByLabel('Fake secret 1 name')).toHaveValue('DATABASE_URL');
  await expect(dialog.getByLabel('Fake secret 1 value')).toHaveValue(/^postgresql:\/\/billing_app:.+@billing-db-primary\.internal/);
  await dialog.getByLabel('Fake secret 9 name').fill('DATABASE_URL');
  await expect(dialog.getByText('DATABASE_URL is used twice.')).toBeVisible();
  await expect(dialog.getByRole('button', { name: 'Create tripwire' })).toBeDisabled();
  await dialog.getByLabel('Fake secret 9 name').fill('ADMIN_PASSWORD');
  await dialog.getByLabel('Fake secret 9 value').fill('hunter2-decoy');
  const stripe = await dialog.getByLabel('Fake secret 3 value').inputValue();
  await shoot(page, 'create');
  await dialog.getByRole('button', { name: 'Create tripwire' }).click();
  const token = (await page.getByTestId('tripwire-token').textContent())!;
  expect(token).toMatch(/^kvs_/);
  await expect(page.locator('pre.codeblock')).toContainText(`KEYVAULT_TOKEN=${token}`);
  await shoot(page, 'plant');
  await page.getByRole('button', { name: "I've copied it" }).click();
  const card = page.getByRole('article', { name: 'Old laptop backup' });
  await expect(card.getByText('Armed')).toBeVisible();
  await shoot(page, 'armed');

  // the thief uses the real CLI code against the real server
  const env = await fetchEnvironment(baseURL!, token);
  const stolen = Object.fromEntries(env.secrets.map((s) => [s.name, s.value]));
  expect(env.environmentName).toBe('Production');
  expect(stolen.ADMIN_PASSWORD).toBe('hunter2-decoy');
  expect(stolen.STRIPE_SECRET_KEY).toBe(stripe);
  await fetchEnvironment(baseURL!, token);

  // the page notices by itself, the banner follows the admin around until it is acknowledged
  await expect(card.getByText('Triggered')).toBeVisible({ timeout: 25_000 });
  await expect(card.getByText(/^Used 2 times/)).toBeVisible();
  await expect(card.getByText(/keyvault-cli/)).toBeVisible();
  await shoot(page, 'triggered');
  await page.getByRole('link', { name: 'Secrets', exact: true }).click();
  await expect(page.getByRole('alert')).toContainText('Someone is using stolen credentials.');
  await shoot(page, 'banner');
  await page.getByRole('link', { name: 'Activity', exact: true }).click();
  await expect(page.getByText('someone has stolen credentials')).toBeVisible();
  await page.getByRole('alert').getByRole('link', { name: 'Review' }).click();
  await card.getByRole('button', { name: 'Acknowledge' }).click();
  await expect(card.getByText('Armed')).toBeVisible();
  await page.getByRole('link', { name: 'Secrets', exact: true }).click();
  await expect(page.getByRole('button', { name: 'Add secret' }).first()).toBeVisible();
  await expect(page.getByRole('alert')).toHaveCount(0);

  // alerts link opens the webhook form with only this event chosen
  await page.getByRole('link', { name: 'Tripwires' }).click();
  await page.getByRole('link', { name: 'Set up alerts' }).click();
  await expect(page.getByRole('dialog').getByRole('button', { name: 'tripwire.triggered' })).toHaveAttribute('aria-pressed', 'true');
  await expect(page.getByRole('dialog').getByRole('button', { name: 'secret.created' })).toHaveAttribute('aria-pressed', 'false');
  await page.getByRole('dialog').getByRole('button', { name: 'Cancel' }).click();

  // deleting it makes the token look revoked
  await page.getByRole('link', { name: 'Tripwires' }).click();
  await card.getByRole('button', { name: 'Delete Old laptop backup' }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Delete tripwire' }).click();
  await expect(card).toHaveCount(0);
  await expect(fetchEnvironment(baseURL!, token)).rejects.toThrow('Invalid, expired or revoked service token');
});

test('a decoy that repeats a real secret is refused', async ({ browser }) => {
  const { page } = await newUser(browser, 'Grace');
  await createProject(page, 'Ledger');
  await page.getByRole('button', { name: 'Add secret' }).first().click();
  await page.getByLabel('Name').fill('REAL_PASSWORD');
  await page.locator('#secret-value').fill('the-actual-password-1');
  await page.getByRole('dialog').getByRole('button', { name: /Add|Save/ }).last().click();
  await expect(page.getByText('REAL_PASSWORD', { exact: true })).toBeVisible();
  await page.getByRole('link', { name: 'Tripwires' }).click();
  await page.getByRole('button', { name: 'Create a tripwire' }).click();
  await page.getByLabel('Name', { exact: true }).fill('Oops');
  await page.getByLabel('Fake secret 2 value').fill('the-actual-password-1');
  await page.getByRole('button', { name: 'Create tripwire' }).click();
  await expect(page.getByText(/REDIS_URL has the same value as a real secret/)).toBeVisible();
});
