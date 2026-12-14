import { expect, Page, test } from '@playwright/test';
import { nav, openConsole, saveAndApply, watchForErrors } from '../lib/console';
import { adminJSON, panelConsoleUrl } from '../lib/env';

// The Add-ons page shows plugins' panels. Plain Aegis has none, so its Console must look as it always has.

async function openPanelConsole(page: Page): Promise<void> {
  await page.goto(panelConsoleUrl());
  await expect(page.getByRole('heading', { name: 'Aegis Console' })).toBeVisible();
}

test('plain Aegis: no plugins, no Add-ons menu item', async ({ page }) => {
  const problems = watchForErrors(page);
  expect(await adminJSON<{ plugins: unknown[] }>('/api/v1/plugins')).toEqual({ plugins: [] });
  const caps = await adminJSON<{ code_steps: { id: string }[] }>('/api/v1/capabilities');
  expect(caps.code_steps.map((c) => c.id), 'only the built-in code step, so no code step picker').toEqual(['digits']);
  await openConsole(page);
  await expect(page.getByRole('navigation').getByText('Raw YAML', { exact: true })).toBeVisible();
  await expect(page.getByRole('navigation').getByText('Add-ons', { exact: true })).toHaveCount(0);
  // An old link to the page lands on Overview instead of an empty page.
  await page.goto(`${page.url().split('#')[0]}#add-ons`);
  await expect(page).toHaveURL(/#overview$/);
  expect(problems).toEqual([]);
});

test('a plugin panel: shown, saved, and still saved after a reload', async ({ page }) => {
  const problems = watchForErrors(page);
  await openPanelConsole(page);
  await nav(page, 'Add-ons');
  const card = page.getByTestId('plugin-e2e-demo');
  await expect(card.getByText('Demo panel')).toBeVisible();
  await expect(card.getByText('Checks run')).toBeVisible();
  await expect(card.getByText('Watch', { exact: true }).first()).toBeVisible(); // the status badge

  const save = card.getByRole('button', { name: 'Save' });
  await expect(save).toBeDisabled();
  await card.getByText('Enforce', { exact: true }).click();
  await card.getByLabel('Limit').fill('25');
  const put = page.waitForResponse((r) => r.url().endsWith('/api/v1/plugins/e2e-demo') && r.request().method() === 'PUT');
  await save.click();
  const res = await put;
  expect(res.status(), await res.text()).toBe(200);
  expect(res.request().postDataJSON()).toEqual({ values: { mode: 'enforce', limit: 25 } });
  await expect(save).toBeDisabled();
  await expect(card.getByText('Active', { exact: true })).toBeVisible();

  await page.reload();
  await expect(page).toHaveURL(/#add-ons$/);
  const again = page.getByTestId('plugin-e2e-demo');
  await expect(again.getByRole('radio', { name: 'Enforce' })).toBeChecked();
  await expect(again.getByLabel('Limit')).toHaveValue('25');
  await expect(again.getByText('items', { exact: true }), 'the unit is shown').toBeVisible();

  // Lists, under their group heading.
  await expect(again.getByText('Lists', { exact: true })).toBeVisible();
  await again.getByLabel('Paths').fill('/admin');
  await again.getByLabel('Paths').press('Enter');
  await again.getByLabel('Days').click();
  await page.getByRole('option', { name: 'Saturday' }).click();
  await again.getByText('Demo panel').click(); // close the drop-down
  const put2 = page.waitForResponse((r) => r.url().endsWith('/api/v1/plugins/e2e-demo') && r.request().method() === 'PUT');
  await again.getByRole('button', { name: 'Save' }).click();
  expect((await put2).request().postDataJSON()).toEqual({ values: { paths: ['/admin'], days: ['sat'] } });
  await page.reload();
  const third = page.getByTestId('plugin-e2e-demo');
  await expect(third.getByText('/admin', { exact: true })).toBeVisible();
  await expect(third.getByText('Saturday', { exact: true })).toBeVisible();

  // Table field: add a row via the modal, save, and verify it persists after reload.
  await third.getByRole('button', { name: 'Add rule' }).click();
  const modal = page.getByRole('dialog');
  await modal.getByLabel('Rule name').fill('bot-slow');
  await modal.getByLabel('Rate').fill('45');
  await modal.getByLabel('Tags').fill('applebot');
  await modal.getByLabel('Tags').press('Enter');
  await modal.getByRole('button', { name: 'Add to list' }).click();
  const put3 = page.waitForResponse((r) => r.url().endsWith('/api/v1/plugins/e2e-demo') && r.request().method() === 'PUT');
  await third.getByRole('button', { name: 'Save' }).click();
  expect((await put3).status()).toBe(200);
  await page.reload();
  const fourth = page.getByTestId('plugin-e2e-demo');
  await expect(fourth.getByText('bot-slow', { exact: true })).toBeVisible();
  await expect(fourth.getByText('45 /min', { exact: true })).toBeVisible();
  await expect(fourth.getByText('applebot', { exact: true })).toBeVisible();
  expect(problems).toEqual([]);
});

test('a plugin code step is offered in Scoring & challenges and reaches the live config', async ({ page }) => {
  const problems = watchForErrors(page);
  await openPanelConsole(page);
  await nav(page, 'Protection');
  await page.getByRole('tab', { name: /Scoring & challenges/ }).click();
  const picker = page.getByTestId('code-style');
  await expect(picker).toHaveValue('Six-digit picture');
  await picker.click();
  await page.getByRole('option', { name: /Demo word/ }).click();
  await expect(page.getByTestId('hold-step').getByText('Type the word on the page.')).toBeVisible(); // its summary
  await saveAndApply(page);
  const cfg = await (await page.request.get(`${panelConsoleUrl()}/api/v1/config`)).json();
  expect(cfg.challenge.step_up.code).toBe('e2e-word');

  // Block (403) and back keeps the plugin's step.
  const after = page.getByTestId('code-step');
  await after.getByText('Block (403)', { exact: true }).click();
  await expect(picker).toHaveCount(0);
  await after.getByText('Code', { exact: true }).click();
  await expect(picker).toHaveValue('Demo word');
  expect(problems).toEqual([]);
});

test('a plugin action asks first, then shows its answer', async ({ page }) => {
  const problems = watchForErrors(page);
  await openPanelConsole(page);
  await nav(page, 'Add-ons');
  const card = page.getByTestId('plugin-e2e-demo');
  await card.getByRole('button', { name: 'Run check' }).click();
  const dialog = page.getByRole('dialog');
  await expect(dialog.getByText('Run the demo check now?')).toBeVisible();
  const post = page.waitForResponse((r) => r.url().endsWith('/api/v1/plugins/e2e-demo/actions/check'));
  await dialog.getByRole('button', { name: 'Run check' }).click();
  expect((await post).status()).toBe(200);
  await expect(card.getByText('Demo check passed.')).toBeVisible();
  await expect(card.getByText('Checks run').locator('xpath=..')).toContainText('1');
  expect(problems).toEqual([]);
});
