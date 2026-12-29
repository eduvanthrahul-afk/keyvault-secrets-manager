import { expect, test, type Browser, type Page } from '@playwright/test';
import { b64, generateKeyPair } from '../../packages/crypto/src/index';

const PASSWORD = 'analytical engine notes 1843';
const NEW_PASSWORD = 'difference engine number two';
const SHOTS = process.env.GUARDIAN_SHOTS;

interface User { page: Page; email: string; name: string }

async function shot(page: Page, name: string, at?: string) {
  if (!SHOTS) return;
  const size = page.viewportSize()!;
  for (const theme of ['light', 'dark'] as const) {
    await page.evaluate((t) => document.documentElement.setAttribute('data-theme', t), theme);
    await page.screenshot({ path: `${SHOTS}/${name}-${theme}.png` });
  }
  await page.evaluate(() => document.documentElement.setAttribute('data-theme', 'light'));
  await page.setViewportSize({ width: 390, height: 844 });
  if (at) await page.locator(at).scrollIntoViewIfNeeded();
  await page.waitForTimeout(150);
  await page.screenshot({ path: `${SHOTS}/${name}-390.png` });
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  await page.setViewportSize(size);
}

async function newUser(browser: Browser, name: string): Promise<User> {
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
  return { page, email, name };
}

async function unlockAgain(page: Page) {
  await page.reload();
  await page.getByLabel('Master password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Unlock', exact: true }).click();
}

/** Ada owns a project with one secret and everyone else in it. */
async function projectWith(ada: User, others: User[]) {
  const { page } = ada;
  await page.getByRole('button', { name: 'New project' }).first().click();
  await page.getByLabel('Project name').fill('engine');
  await page.getByRole('button', { name: 'Create project' }).click();
  await page.getByRole('button', { name: 'Add secret' }).first().click();
  await page.getByLabel('Name').fill('API_KEY');
  await page.locator('#secret-value').fill('still-here-after-recovery');
  await page.getByRole('dialog').getByRole('button', { name: 'Add secret' }).click();
  await expect(page.getByRole('dialog')).toBeHidden();
  const url = page.url();
  await page.goto(url.replace(/secrets.*/, 'members'));
  await page.getByLabel('Master password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Unlock', exact: true }).click();
  for (const o of others) {
    await page.getByRole('button', { name: 'Add member' }).click();
    await page.getByLabel('Email').fill(o.email);
    await page.getByRole('button', { name: 'Find account' }).click();
    await page.getByLabel(/I've confirmed this fingerprint/).check();
    await page.getByRole('button', { name: `Add ${o.name}` }).click();
    await expect(page.locator('.member', { hasText: o.email })).toBeVisible();
  }
}

async function setUpGuardians(ada: User, guardians: User[]) {
  const { page } = ada;
  await page.getByRole('link', { name: 'Account & security' }).click();
  await page.getByRole('button', { name: 'Choose guardians' }).click();
  const dialog = page.getByRole('dialog');
  for (const g of guardians) await dialog.getByRole('checkbox', { name: new RegExp(g.email) }).check();
  await shot(page, 'setup');
  await dialog.getByRole('button', { name: 'Continue' }).click();
  await dialog.getByLabel('Master password').fill('wrong password entirely');
  await dialog.getByRole('button', { name: 'Set up guardians' }).click();
  await expect(dialog.getByText('Current master password is incorrect')).toBeVisible({ timeout: 30_000 });
  await dialog.getByLabel('Master password').fill(PASSWORD);
  await dialog.getByRole('button', { name: 'Set up guardians' }).click();
  await expect(dialog.getByText('Save your new recovery key')).toBeVisible({ timeout: 30_000 });
  await shot(page, 'kit');
  await expect(dialog.getByRole('button', { name: 'Done' })).toBeDisabled();
  await dialog.getByLabel(/I've stored the new recovery key/).check();
  await dialog.getByRole('button', { name: 'Done' }).click();
  await expect(page.locator('#guardians').getByText(/together can get you back in/)).toBeVisible();
}

async function askGuardians(browser: Browser, email: string) {
  const page = await (await browser.newContext()).newPage();
  await page.goto('/recover');
  await page.getByRole('button', { name: 'Ask my guardians' }).first().click();
  await page.getByLabel('Email').fill(email);
  await page.locator('form').getByRole('button', { name: 'Ask my guardians' }).click();
  await expect(page.getByRole('heading', { name: 'Call your guardians' })).toBeVisible({ timeout: 30_000 });
  const code = (await page.locator('.guardian-code').innerText()).replace(/\s/g, '');
  expect(code).toMatch(/^\d{20}$/);
  return { page, code };
}

async function typeCode(page: Page, code: string) {
  const field = page.getByRole('dialog').getByLabel('Their code');
  await field.fill('');
  await field.pressSequentially(code);
}

test('two of three guardians get the owner back in after the password is lost', async ({ browser }) => {
  test.setTimeout(240_000);
  const [ada, bob, carol, dan] = [await newUser(browser, 'Ada'), await newUser(browser, 'Bob'), await newUser(browser, 'Carol'), await newUser(browser, 'Dan')];
  await projectWith(ada, [bob, carol, dan]);
  await setUpGuardians(ada, [bob, carol, dan]);
  await shot(ada.page, 'owner', '#guardians .panel');

  // Bob sees he was picked, checks Ada's key and accepts
  await unlockAgain(bob.page);
  await expect(bob.page.getByText('Ada picked you as a guardian.')).toBeVisible();
  await shot(bob.page, 'picked');
  await bob.page.getByRole('link', { name: 'See what it means' }).click();
  await expect(bob.page.getByRole('button', { name: 'Accept' })).toBeDisabled();
  await bob.page.getByLabel(/I've confirmed this fingerprint with Ada/).check();
  await shot(bob.page, 'accept');
  await bob.page.getByRole('button', { name: 'Accept' }).click();
  await expect(bob.page.locator('.held-row').getByText('Verified')).toBeVisible();

  // Ada lost everything and asks from a new browser
  const lost = await askGuardians(browser, ada.email);
  await expect(lost.page.getByText('Waiting for the first guardian')).toBeVisible();
  await shot(lost.page, 'code');

  // Ada's own signed-in session is warned
  await unlockAgain(ada.page);
  await expect(ada.page.getByText('Someone asked your guardians to recover this account.')).toBeVisible();
  await shot(ada.page, 'alarm');

  // Bob types the code: a slip, a wrong code, then the right one
  await bob.page.goto('/app');
  await bob.page.getByLabel('Master password').fill(PASSWORD);
  await bob.page.getByRole('button', { name: 'Unlock', exact: true }).click();
  await expect(bob.page.getByText('Ada is locked out and needs your help.')).toBeVisible();
  await shot(bob.page, 'asked');
  await bob.page.getByRole('link', { name: 'Help Ada' }).click();
  const dialog = bob.page.getByRole('dialog');
  await typeCode(bob.page, lost.code.replace(/^./, (d) => String((Number(d) + 1) % 10)));
  await dialog.getByRole('button', { name: 'Send my piece' }).click();
  await expect(dialog.getByText('One of the digits is wrong')).toBeVisible();
  const other = await askGuardians(browser, dan.email); // a valid code, but for somebody else
  await typeCode(bob.page, other.code);
  await dialog.getByRole('button', { name: 'Send my piece' }).click();
  await expect(dialog.getByText(/does not belong to any open request for Ada/)).toBeVisible({ timeout: 30_000 });
  await typeCode(bob.page, lost.code);
  await shot(bob.page, 'help');
  await dialog.getByRole('button', { name: 'Send my piece' }).click();
  await expect(dialog.getByText('Your piece is on its way')).toBeVisible({ timeout: 30_000 });
  await dialog.getByRole('button', { name: 'Done' }).click();
  await expect(lost.page.getByText('Bob sent their piece')).toBeVisible();
  await expect(lost.page.getByText('One more guardian is needed')).toBeVisible();
  await shot(lost.page, 'one-reply');

  // Dan never confirmed being a guardian and never checked Ada's key; he can still help
  await dan.page.goto('/app/account');
  await dan.page.getByLabel('Master password').fill(PASSWORD);
  await dan.page.getByRole('button', { name: 'Unlock', exact: true }).click();
  await dan.page.getByRole('button', { name: 'Help Ada' }).click();
  await expect(dan.page.getByText(/You never checked Ada's key/)).toBeVisible();
  await typeCode(dan.page, lost.code);
  await dan.page.getByRole('button', { name: 'Send my piece' }).click();
  await expect(dan.page.getByText('Your piece is on its way')).toBeVisible({ timeout: 30_000 });

  // the key is whole again
  await expect(lost.page.getByRole('heading', { name: 'Choose a new password' })).toBeVisible();
  await shot(lost.page, 'new-password');
  await lost.page.getByLabel('New master password').fill(NEW_PASSWORD);
  await lost.page.getByRole('button', { name: 'Set new password' }).click();
  await expect(lost.page.getByRole('heading', { name: 'Save your Emergency Kit' })).toBeVisible({ timeout: 30_000 });
  await expect(lost.page.getByText(/None of these guardians had checked/)).toHaveCount(0); // Bob had
  await lost.page.getByLabel("I've stored my recovery key").check();
  await lost.page.getByRole('button', { name: 'Open my vault' }).click();
  await lost.page.getByLabel('Email').fill(ada.email);
  await lost.page.getByLabel('Master password').fill(NEW_PASSWORD);
  await lost.page.getByRole('button', { name: 'Sign in' }).click();
  await lost.page.getByRole('link', { name: 'engine' }).first().click({ timeout: 30_000 });
  await lost.page.getByRole('button', { name: /Reveal all/ }).click();
  await expect(lost.page.getByText('still-here-after-recovery')).toBeVisible();

  // the shares are used up
  await lost.page.getByRole('link', { name: 'Account & security' }).click();
  await expect(lost.page.getByText('Your guardians need to be set up again.')).toBeVisible();
  await lost.page.locator('#guardians').scrollIntoViewIfNeeded();
  await shot(lost.page, 'ended', '#guardians .notice');
  await unlockAgain(bob.page);
  await expect(bob.page.getByRole('heading', { name: 'Guardians', exact: true })).toBeVisible();
  await expect(bob.page.locator('.held-row')).toHaveCount(0);
});

test('a server that swaps the key, and a stranger, both get nothing', async ({ browser }) => {
  test.setTimeout(180_000);
  const [ada, bob, carol] = [await newUser(browser, 'Ada'), await newUser(browser, 'Bob'), await newUser(browser, 'Carol')];
  await projectWith(ada, [bob, carol]);
  await setUpGuardians(ada, [bob, carol]);

  const lost = await askGuardians(browser, ada.email);
  // The server shows Bob its own one-time key instead of the requester's
  const evil = b64.encode(generateKeyPair().publicKey);
  let approvals = 0;
  bob.page.on('request', (r) => { if (r.url().includes('/approve')) approvals++; });
  await bob.page.route('**/api/guardian/shares', async (route) => {
    const res = await route.fetch();
    const body = await res.json();
    for (const s of body) for (const r of s.requests) r.publicKey = evil;
    await route.fulfill({ response: res, json: body });
  });
  await unlockAgain(bob.page);
  await bob.page.getByRole('link', { name: 'Help Ada' }).click();
  await typeCode(bob.page, lost.code);
  await bob.page.getByRole('button', { name: 'Send my piece' }).click();
  await expect(bob.page.getByText(/someone may be interfering/)).toBeVisible({ timeout: 30_000 });
  expect(approvals).toBe(0);

  // Bob decides it is not her
  await bob.page.getByRole('button', { name: "It wasn't Ada" }).click();
  await expect(bob.page.getByText(/Request declined/)).toBeVisible();

  // Ada is still signed in elsewhere and stops the request
  await unlockAgain(ada.page);
  await ada.page.getByRole('button', { name: "This isn't me, stop it" }).click();
  await expect(ada.page.getByText('Request stopped.')).toBeVisible();
  await expect(ada.page.getByText('Someone asked your guardians to recover this account.')).toHaveCount(0);
  await expect(ada.page.getByText('stopped a recovery request')).toBeVisible();

  // removing them needs the password and hands out a new kit
  await ada.page.getByRole('button', { name: 'Remove guardians' }).click();
  await ada.page.getByRole('dialog').getByLabel('Master password').fill(PASSWORD);
  await ada.page.getByRole('dialog').getByRole('button', { name: 'Remove guardians' }).click();
  await ada.page.getByRole('dialog').getByLabel(/I've stored the new recovery key/).check({ timeout: 30_000 });
  await ada.page.getByRole('dialog').getByRole('button', { name: 'Done' }).click();
  await expect(ada.page.getByRole('heading', { name: 'Nobody can help you yet' })).toBeVisible();
});
