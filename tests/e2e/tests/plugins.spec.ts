import { expect, Page, request, test } from '@playwright/test';
import { nav, openConsole, saveAndApply, watchForErrors } from '../lib/console';
import crypto from 'node:crypto';
import { adminJSON, panelAdminJSON, panelAdminPUT, panelConsoleUrl, panelProxyUrl, state } from '../lib/env';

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

test('a plugin panel: glance card, Configure drawer, saved across reload, and View events link', async ({ page }) => {
  const problems = watchForErrors(page);
  await openPanelConsole(page);
  await nav(page, 'Add-ons');
  const card = page.getByTestId('plugin-e2e-demo');
  await expect(card.getByText('Demo panel')).toBeVisible();
  await expect(card.getByText('Checks run')).toBeVisible();
  await expect(card.getByText('Watch', { exact: true }).first()).toBeVisible(); // the status badge
  await expect(card.getByText('Detail counter'), 'secondary breakdown stays inside the drawer').toHaveCount(0);

  // Open the Configure drawer and change mode + limit together.
  await card.getByRole('button', { name: 'Configure' }).click();
  const drawer = page.getByTestId('plugin-drawer-e2e-demo');
  const save = drawer.getByRole('button', { name: 'Save' });
  await expect(save).toBeDisabled();
  await drawer.getByText('Enforce', { exact: true }).click();
  await drawer.getByLabel('Limit').fill('25');
  const put = page.waitForResponse((r) => r.url().endsWith('/api/v1/plugins/e2e-demo') && r.request().method() === 'PUT');
  await save.click();
  const res = await put;
  expect(res.status(), await res.text()).toBe(200);
  expect(res.request().postDataJSON()).toEqual({ values: { mode: 'enforce', limit: 25 } });
  await expect(save).toBeDisabled();

  // Check Details & status tab inside the drawer shows the secondary breakdown counter.
  await drawer.getByRole('tab', { name: /Details/ }).click();
  await expect(drawer.getByText('Detail counter')).toBeVisible();

  await page.reload();
  await expect(page).toHaveURL(/#add-ons$/);
  const again = page.getByTestId('plugin-e2e-demo');
  await expect(again.getByText('Active', { exact: true })).toBeVisible();
  await expect(again.getByRole('radio', { name: 'Enforce' })).toBeChecked();
  await again.getByRole('button', { name: 'Configure' }).click();
  const drawer2 = page.getByTestId('plugin-drawer-e2e-demo');
  await expect(drawer2.getByLabel('Limit')).toHaveValue('25');
  await expect(drawer2.getByText('items', { exact: true }), 'the unit is shown').toBeVisible();

  // Lists, under their group heading.
  await expect(drawer2.getByText('Lists', { exact: true })).toBeVisible();
  await drawer2.getByLabel('Paths').fill('/admin');
  await drawer2.getByLabel('Paths').press('Enter');
  await drawer2.getByLabel('Days').click();
  await page.getByRole('option', { name: 'Saturday' }).click();
  await drawer2.getByText('Lists', { exact: true }).click(); // close the drop-down
  const put2 = page.waitForResponse((r) => r.url().endsWith('/api/v1/plugins/e2e-demo') && r.request().method() === 'PUT');
  await drawer2.getByRole('button', { name: 'Save' }).click();
  expect((await put2).request().postDataJSON()).toEqual({ values: { paths: ['/admin'], days: ['sat'] } });
  await page.reload();
  const third = page.getByTestId('plugin-e2e-demo');
  await third.getByRole('button', { name: 'Configure' }).click();
  const drawer3 = page.getByTestId('plugin-drawer-e2e-demo');
  await expect(drawer3.getByText('/admin', { exact: true })).toBeVisible();
  await expect(drawer3.getByText('Saturday', { exact: true })).toBeVisible();

  // Table field: add a row via the modal, save, and verify it persists after reload.
  await drawer3.getByRole('button', { name: 'Add rule' }).click();
  const modal = page.getByRole('dialog').last();
  await modal.getByLabel('Rule name').fill('bot-slow');
  await modal.getByLabel('Rate').fill('45');
  await modal.getByLabel('Tags').fill('applebot');
  await modal.getByLabel('Tags').press('Enter');
  await modal.getByRole('button', { name: 'Add to list' }).click();
  const put3 = page.waitForResponse((r) => r.url().endsWith('/api/v1/plugins/e2e-demo') && r.request().method() === 'PUT');
  await drawer3.getByRole('button', { name: 'Save' }).click();
  expect((await put3).status()).toBe(200);
  await page.reload();
  const fourth = page.getByTestId('plugin-e2e-demo');
  await fourth.getByRole('button', { name: 'Configure' }).click();
  const drawer4 = page.getByTestId('plugin-drawer-e2e-demo');
  await expect(drawer4.getByText('bot-slow', { exact: true })).toBeVisible();
  await expect(drawer4.getByText('45 /min', { exact: true })).toBeVisible();
  await expect(drawer4.getByText('applebot', { exact: true })).toBeVisible();

  // View events link jumps to Events pre-filtered to the panel's tag prefix.
  await drawer4.getByRole('button', { name: 'View events' }).click();
  await expect(page).toHaveURL(/#events$/);
  await expect(page.getByTestId('active-tag-filter')).toContainText('Tag: demo:');
  expect(problems).toEqual([]);
});

test('Watch → Enforce shows what the add-on would have matched before it saves', async ({ page }) => {
  const problems = watchForErrors(page);
  await panelAdminPUT('/api/v1/plugins/e2e-demo', { values: { mode: 'observe' } });
  // Requests the demo plugin tags demo:hit: three on one page, one on another.
  const visitor = await request.newContext({ baseURL: panelProxyUrl(), extraHTTPHeaders: { host: 'panels.test' }, maxRedirects: 0 });
  for (const p of ['/demo-hit/sign-in', '/demo-hit/sign-in', '/demo-hit/sign-in', '/demo-hit/watches']) {
    expect((await visitor.get(p)).status(), p).toBe(200);
  }
  await visitor.dispose();

  await openPanelConsole(page);
  await nav(page, 'Add-ons');
  const card = page.getByTestId('plugin-e2e-demo');
  const puts: unknown[] = [];
  page.on('request', (r) => {
    if (r.method() === 'PUT' && r.url().endsWith('/api/v1/plugins/e2e-demo')) puts.push(r.postDataJSON());
  });

  // Clicking Enforce only checks; nothing is saved until Confirm.
  await card.getByText('Enforce', { exact: true }).click();
  const hint = card.getByTestId('enforce-hint');
  await expect(hint).toContainText(/Enforcing would have matched \d+ requests across 2 paths in the last 24 hours\./);
  await expect(hint.getByText('/demo-hit/sign-in', { exact: true }), 'the busiest page comes first').toBeVisible();
  await expect(hint.getByText('/demo-hit/watches', { exact: true })).toBeVisible();
  await expect(card.getByRole('radio', { name: 'Watch' })).toBeChecked();
  await hint.getByRole('button', { name: 'Cancel' }).click();
  await expect(hint).toHaveCount(0);
  expect(puts, 'Cancel saves nothing').toEqual([]);

  await card.getByText('Enforce', { exact: true }).click();
  const put = page.waitForResponse((r) => r.url().endsWith('/api/v1/plugins/e2e-demo') && r.request().method() === 'PUT');
  await hint.getByRole('button', { name: 'Confirm Enforce' }).click();
  expect((await put).request().postDataJSON()).toEqual({ values: { mode: 'enforce' } });
  await expect(card.getByRole('radio', { name: 'Enforce' })).toBeChecked();
  await expect(hint).toHaveCount(0);

  // The Configure drawer shows the same check above Save, and Review events opens them.
  await panelAdminPUT('/api/v1/plugins/e2e-demo', { values: { mode: 'observe' } });
  await page.reload();
  await page.getByTestId('plugin-e2e-demo').getByRole('button', { name: 'Configure' }).click();
  const drawer = page.getByTestId('plugin-drawer-e2e-demo');
  await expect(drawer.getByTestId('enforce-hint')).toHaveCount(0);
  await drawer.getByText('Enforce', { exact: true }).click();
  const drawerHint = drawer.getByTestId('enforce-hint');
  await expect(drawerHint).toContainText('across 2 paths');
  await expect(drawerHint.getByRole('button', { name: 'Confirm Enforce' }), 'Save is the confirm in the drawer').toHaveCount(0);
  await drawerHint.getByRole('button', { name: 'Review events' }).click();
  await expect(page).toHaveURL(/#events$/);
  await expect(page.getByTestId('active-tag-filter')).toContainText('Tag: demo:');
  expect(await demoMode(page), 'the drawer saved nothing').toBe('observe');
  expect(problems).toEqual([]);
});

async function demoMode(page: Page): Promise<unknown> {
  const body = (await (await page.request.get(`${panelConsoleUrl()}/api/v1/plugins`)).json()) as { plugins: { id: string; fields: { key: string; value: unknown }[] }[] };
  return body.plugins.find((p) => p.id === 'e2e-demo')?.fields.find((f) => f.key === 'mode')?.value;
}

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

test("an add-on check's page script runs under the challenge CSP and its answer reaches the check", async ({ browser }) => {
  type Solved = { kind: string; reason?: string; user_agent?: string };
  const reasonFor = async (ua: string): Promise<string> => {
    let reason = '';
    await expect
      .poll(async () => {
        const { events } = await panelAdminJSON<{ events: Solved[] }>('/api/v1/events?limit=500');
        reason = events.find((e) => e.kind === 'challenge.solved' && (e.user_agent ?? '').includes(ua))?.reason ?? '';
        return reason !== '';
      }, { timeout: 15_000 })
      .toBe(true);
    return reason;
  };

  // A real browser: the demo check's script reads its data, adds its answer to the form, and the page sends it.
  const ua = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36 e2e-probe-browser';
  const ctx = await browser.newContext({ userAgent: ua });
  const visitor = await ctx.newPage();
  const blocked: string[] = [];
  visitor.on('console', (m) => {
    if (/Content.Security.Policy/i.test(m.text())) blocked.push(m.text());
  });
  const answered = visitor.waitForResponse((r) => r.url().includes('/verify') && r.request().method() === 'POST', { timeout: 45_000 });
  await visitor.goto(`http://panels.test:${state().panelProxyPort}/demo-check/browser`);
  const res = await answered;
  expect(res.status(), 'the answer to /verify').toBeLessThan(400);
  expect(res.request().postData(), 'the page sent the check answer').toContain('e2e_probe=seen%3Ae2e-data');
  await expect(visitor.getByRole('heading', { name: 'origin ok' })).toBeVisible();
  expect(blocked, 'nothing on the challenge page was blocked by its CSP').toEqual([]);
  await ctx.close();
  expect(await reasonFor('e2e-probe-browser')).toContain('e2e-probe-observed:probe_ok');
  // The check's tag is on the answer's event, so the add-on's View events link (?tag=) finds it.
  const tagged = await panelAdminJSON<{ events: Solved[] }>('/api/v1/events?tag=e2e-probe:&limit=500');
  expect(tagged.events.some((e) => e.kind === 'challenge.solved' && (e.user_agent ?? '').includes('e2e-probe-browser')), '?tag=e2e-probe: finds the answer').toBe(true);

  // A solver that does the proof of work without running the page's scripts sends no answer: the check sees that.
  const bot = await request.newContext({
    baseURL: panelProxyUrl(),
    extraHTTPHeaders: { host: 'panels.test', 'user-agent': 'e2e-script-free-solver' },
    maxRedirects: 0,
  });
  const page = await (await bot.get('/demo-check/script-free', { headers: { accept: 'text/html' } })).text();
  expect(page, 'the page carries the check data').toContain('data-checks="{&#34;e2e-probe&#34;:&#34;e2e-data&#34;}"');
  const token = /name="token" value="([^"]+)"/.exec(page)![1].replaceAll('&#43;', '+').replaceAll('&amp;', '&');
  const [, nonce, bitsText] = /data-nonce="([^"]+)" data-difficulty="(\d+)"/.exec(page)!;
  const bits = Number(bitsText);
  let solution = 0;
  while (crypto.createHash('sha256').update(`${nonce}:${solution}`).digest().readUInt32BE(0) >>> (32 - bits) !== 0) solution++;
  const verify = await bot.post('/.well-known/aegis/verify', { form: { token, solution: String(solution) }, headers: { accept: 'application/json' } });
  expect(verify.status(), 'the proof of work itself is right').toBeLessThan(400);
  await bot.dispose();
  expect(await reasonFor('e2e-script-free-solver')).toContain('e2e-probe-observed:probe_missing');
});
