// UI click -> API save -> real proxy decision -> UI numbers, on a NON-default profile ("mysite").
// The tests run in order and share one running Aegis, the way an operator changes one live site.
import { expect, test as base } from '@playwright/test';
import { nav, openConsole, saveAndApply, statBefore, watchForErrors } from '../lib/console';
import { adminJSON, consoleUrl, signedBot, SITE, state, Visitor } from '../lib/env';

// Every test also fails on an uncaught page error, a console error or a failed /api/v1 call.
const test = base.extend<{ problems: string[] }>({
  problems: [
    async ({ page }, use) => {
      const problems = watchForErrors(page);
      await use(problems);
      expect(problems, 'the Console must run without errors').toEqual([]);
    },
    { auto: true },
  ],
});
test.describe.configure({ mode: 'serial' });

const DATACENTER = '198.51.100.10';
const SAFELISTED = '203.0.113.10';
const HTML = { accept: 'text/html' };

interface Summary {
  web: { challenged: number; challenge_solved: number; denied: number; datacenter_blocked: number };
}
const summary = () => adminJSON<Summary>('/api/v1/events/summary');

test('1. Datacenter action on the mysite profile challenges datacenter addresses and keeps safelisted ones', async ({ page }) => {
  const before = await Visitor.visit(DATACENTER, '/', HTML);
  expect(before.status, 'before the switch a datacenter visitor is only tagged').toBe(200);
  expect(before.body).toContain('origin ok');

  await openConsole(page);
  // Nothing is stopped yet, so the Overview says why its numbers are zero instead of leaving silent zeros.
  await expect(page.getByTestId('hint-headless')).toBeVisible();
  await expect(page.getByTestId('hint-datacenter'), 'datacenter traffic is only tagged so far').toBeVisible();
  await nav(page, 'Protection');
  await page.getByRole('tab', { name: /IP lists & crawlers/ }).click();
  await page.getByTestId('datacenter-action-mysite').getByText('Challenge (PoW)').click();
  await saveAndApply(page);

  await expect.poll(async () => (await Visitor.visit(DATACENTER, '/', HTML)).body, { timeout: 10_000 }).not.toContain('origin ok');
  const challenged = await Visitor.visit(DATACENTER, '/', HTML);
  expect(challenged.status, 'the challenge, not the site').not.toBe(200);
  const good = await Visitor.visit(SAFELISTED, '/', HTML);
  expect(good.status).toBe(200);
  expect(good.body, 'a safelisted crawler address still gets the site').toContain('origin ok');

  await nav(page, 'Overview');
  await expect.poll(() => statBefore(page, 'DATACENTER & CLOUD', 'mitigated')).toBeGreaterThan(0);
});

// X-Forwarded-For says where the visitor is; mysite.test is mapped to this machine in playwright.config.ts.
test('2. A real browser from a datacenter address solves the proof of work and reaches the site', async ({ browser, page }) => {
  const solvedBefore = (await summary()).web.challenge_solved;
  const ctx = await browser.newContext({ extraHTTPHeaders: { 'x-forwarded-for': '198.51.100.20' } });
  const visitor = await ctx.newPage();
  const answered = visitor.waitForResponse((r) => r.url().includes('/verify'), { timeout: 45_000 });
  await visitor.goto(`http://${SITE}:${state().proxyPort}/`);
  expect((await answered).status(), 'the answer to /verify').toBeLessThan(400);
  await expect(visitor.getByRole('heading', { name: 'origin ok' }), 'after solving, the real site').toBeVisible({ timeout: 45_000 });
  await ctx.close();

  await expect.poll(async () => (await summary()).web.challenge_solved, { timeout: 15_000 }).toBeGreaterThan(solvedBefore);
  await openConsole(page);
  expect(await statBefore(page, 'CHALLENGE WALL STOP RATE', 'solved')).toBeGreaterThan(0);
  expect(await statBefore(page, 'CHALLENGE WALL STOP RATE', 'issued')).toBeGreaterThan(0);
});

test('3. A deny rule written in the Console blocks the live path and shows in Events', async ({ page }) => {
  expect((await Visitor.visit('192.0.2.30', '/secret-test', HTML)).status, 'before the rule').toBe(200);

  await openConsole(page);
  await nav(page, 'Profiles & rules');
  await page.getByRole('textbox').first().click();
  await page.getByRole('option', { name: 'mysite' }).click();
  await page.getByRole('button', { name: 'Add rule' }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByRole('textbox', { name: 'Condition 1 value' }).fill('/secret-test');
  await dialog.getByRole('radio', { name: /^Block/ }).check();
  await dialog.getByRole('button', { name: 'Advanced' }).click();
  await dialog.getByRole('textbox', { name: /^Rule ID/ }).fill('block-secret-test');
  await dialog.getByRole('button', { name: 'Save rule' }).click();
  await saveAndApply(page);

  await expect.poll(async () => (await Visitor.visit('192.0.2.30', '/secret-test', HTML)).status, { timeout: 10_000 }).toBe(403);
  expect((await Visitor.visit('192.0.2.30', '/', HTML)).status, 'the rest of the site is untouched').toBe(200);

  await nav(page, 'Events');
  await expect(page.getByText('/secret-test').first(), 'Events show the path of the denied request').toBeVisible({ timeout: 15_000 });
});

test('4. An MCP call from a datacenter address gets JSON, never a web page; the Agent endpoints preset lets it through', async ({ page }) => {
  const tools = { jsonrpc: '2.0', id: 1, method: 'tools/list' };
  const call = async () => {
    const v = await Visitor.from(DATACENTER);
    try {
      const r = await v.postJSON('/mcp/search', tools);
      return { status: r.status(), type: r.headers()['content-type'] ?? '', body: await r.text() };
    } finally {
      await v.dispose();
    }
  };

  // Test 1 made datacenter addresses prove themselves on this profile. An agent endpoint cannot show a
  // puzzle, so it refuses in JSON (never a web page).
  const refused = await call();
  expect(refused.status).toBe(429);
  expect(refused.type).toContain('application/json');
  expect(refused.body).not.toContain('<html');

  await openConsole(page);
  await nav(page, 'Traffic & agents');
  await expect(page.getByText('tools/list').first(), 'the refused call is still listed by method').toBeVisible({ timeout: 15_000 });

  // The Agent endpoints preset (Profiles & rules) is the Console's way to let /mcp through on this profile.
  await nav(page, 'Profiles & rules');
  await page.getByRole('textbox').first().click();
  await page.getByRole('option', { name: 'mysite' }).click();
  const preset = page.getByText('Agent endpoints', { exact: true }).locator('xpath=ancestor::*[contains(@class,"mantine-Paper-root") or contains(@class,"mantine-Card-root")][1]');
  await preset.locator('.mantine-Switch-track').click();
  await expect(preset.getByRole('switch')).toBeChecked();
  await saveAndApply(page);

  await expect.poll(async () => (await call()).status, { timeout: 10_000 }).toBe(200);
  const ok = await call();
  expect(ok.type).toContain('application/json');
  expect(JSON.parse(ok.body).result.tools[0].name).toBe('search');
});

test('5. Watch only logs the decision; Enforce blocks again', async ({ page }) => {
  await openConsole(page);
  await nav(page, 'Protection');
  await page.getByRole('tab', { name: /Scoring & challenges/ }).click();
  await page.getByText('Watch only', { exact: true }).first().click();
  await saveAndApply(page);
  await expect.poll(async () => (await Visitor.visit('192.0.2.31', '/secret-test', HTML)).status, { timeout: 10_000 }).toBe(200);

  await page.getByText('Enforce', { exact: true }).first().click();
  await saveAndApply(page);
  await expect.poll(async () => (await Visitor.visit('192.0.2.31', '/secret-test', HTML)).status, { timeout: 10_000 }).toBe(403);
});

test('6. Every Console page loads without errors', async ({ page }) => {
  await openConsole(page);
  const pages = ['Overview', 'Events', 'Bans & blocks', 'Traffic & agents', 'Test request', 'Routes', 'Domains', 'Profiles & rules', 'Protection', 'Proxy & identity', 'Integrations', 'Raw YAML'];
  for (const name of pages) {
    await nav(page, name);
    await page.waitForLoadState('networkidle');
    await expect(page.getByRole('main'), `${name} shows content`).not.toBeEmpty();
  }
  for (const tab of ['Scoring & challenges', 'Rate limits', 'IP lists & crawlers', 'Trap paths', 'Web firewall', 'Bot signatures']) {
    await nav(page, 'Protection');
    await page.getByRole('tab', { name: new RegExp(tab) }).click();
    await page.waitForLoadState('networkidle');
  }
});

test('7. Events show the User-Agent and the Referer, never the query string', async ({ page }) => {
  const res = await Visitor.visit('192.0.2.40', '/probe-page?token=secret', {
    ...HTML,
    'user-agent': 'E2E-Probe/1.0',
    referer: 'https://example.net/from?token=also-secret#frag',
  });
  expect(res.status).toBe(200);

  await openConsole(page);
  await nav(page, 'Events');
  await page.getByPlaceholder(/Search IP/).fill('E2E-Probe');
  await page.getByText('/probe-page').first().click();
  const details = page.getByRole('dialog');
  await expect(details.getByText('E2E-Probe/1.0')).toBeVisible();
  await expect(details.getByText('https://example.net/from', { exact: true })).toBeVisible();
  await expect(details.getByText('token=', { exact: false })).toHaveCount(0);
  const events = await adminJSON<{ events: { path?: string; referer?: string; user_agent?: string; status_code?: number; content_type?: string }[] }>('/api/v1/events?limit=50');
  const ev = events.events.find((e) => e.path === '/probe-page');
  expect(ev, 'the event keeps path without the query string').toBeTruthy();
  expect(ev?.referer).toBe('https://example.net/from');
  expect(ev?.user_agent).toBe('E2E-Probe/1.0');
  expect(ev?.status_code, 'the event says what was sent back').toBe(200);
  expect(ev?.content_type).toBe('text/html');
  await expect(details.getByText(/^200 · text\/html/)).toBeVisible();
});

const CHROME_UA = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

test('8. Overview cards open Events with the matching filter and real rows', async ({ page }) => {
  await openConsole(page);
  await expect(page.getByTestId('card-stopped')).toBeVisible();
  await expect(page.getByTestId('hint-headless'), 'challenges have fired, so no zero-state hint').toHaveCount(0);
  await expect(page.getByTestId('hint-datacenter'), 'datacenter traffic is challenged, so no tagging-only hint').toHaveCount(0);

  await page.getByTestId('card-datacenter').click();
  await expect(page.getByRole('checkbox', { name: 'Datacenter only' }), 'the Datacenter filter is on').toBeChecked();
  const dcRows = page.locator('[data-testid="table-events"] tbody tr');
  await expect(dcRows.first()).toBeVisible();
  expect(await dcRows.count(), 'datacenter rows are listed').toBeGreaterThan(0);
  for (const text of await dcRows.allInnerTexts()) expect(text, 'every row is from a datacenter network').toContain('DC');

  await nav(page, 'Overview');
  await page.getByTestId('card-stopped').click();
  await expect(page.getByRole('radio', { name: 'Stopped' }), 'the Stopped filter is on').toBeChecked();
  const stopped = page.locator('[data-testid="table-events"] tbody tr');
  await expect(stopped.first()).toBeVisible();
  expect(await stopped.count(), 'stopped rows are listed').toBeGreaterThan(0);
  for (const text of await stopped.allInnerTexts()) expect(text, 'no allowed request is listed as stopped').not.toMatch(/\ballow\b/i);

  await nav(page, 'Overview');
  await page.getByTestId('card-challenged').click();
  await expect(page.getByRole('radio', { name: 'Challenged' })).toBeChecked();
  for (const text of await page.locator('[data-testid="table-events"] tbody tr').allInnerTexts()) expect(text).toMatch(/challenge/i);
});

test('9. The Events table fits 1280px, and the columns you pick stay after a reload', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  expect((await Visitor.visit('192.0.2.41', '/ua-page', { ...HTML, 'user-agent': CHROME_UA })).status).toBe(200);

  await openConsole(page);
  await nav(page, 'Events');
  const table = page.getByTestId('table-events');
  await expect(table.locator('tbody tr').first()).toBeVisible();
  const fits = await table.evaluate((el) => el.scrollWidth <= el.clientWidth + 1);
  expect(fits, 'no sideways scroll by default at 1280px').toBe(true);

  await page.getByRole('button', { name: 'Columns' }).click();
  for (const name of ['User-Agent', 'Status', 'Browser', 'Platform']) await page.getByRole('checkbox', { name, exact: true }).check();
  await page.keyboard.press('Escape');

  const showsColumns = async () => {
    await page.getByPlaceholder(/Search IP/).fill('ua-page');
    const row = table.locator('tbody tr', { hasText: '/ua-page' }).first();
    await expect(row).toBeVisible();
    const text = await row.innerText();
    expect(text, 'status').toContain('200');
    expect(text, 'browser parsed from the User-Agent').toContain('Chrome');
    expect(text, 'platform parsed from the User-Agent').toContain('Linux');
    await expect(row.getByText(CHROME_UA)).toBeVisible();
  };
  await showsColumns();

  await page.reload();
  await expect(page.getByRole('heading', { name: 'Aegis Console' })).toBeVisible();
  // Reload keeps the page (#events), so there is no need to click Events again.
  await expect(table).toBeVisible();
  await showsColumns();
});

test('10. A rule built with the guided builder blocks the live path', async ({ page }) => {
  expect((await Visitor.visit('192.0.2.50', '/builder-blocked', HTML)).status, 'before the rule').toBe(200);

  await openConsole(page);
  await nav(page, 'Profiles & rules');
  await page.getByRole('textbox').first().click();
  await page.getByRole('option', { name: 'mysite' }).click();
  await page.getByRole('button', { name: 'Add rule' }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByRole('textbox', { name: 'Condition 1 value' }).fill('/builder-blocked');
  await dialog.getByRole('radio', { name: /^Block/ }).check();
  await expect(dialog.getByTestId('rule-summary'), 'the rule is explained in plain words').toContainText(
    'When the path matches /builder-blocked: Block (HTTP 403), keeping verified crawlers allowed.',
  );
  await dialog.getByRole('button', { name: 'Save rule' }).click();
  await saveAndApply(page);

  await expect.poll(async () => (await Visitor.visit('192.0.2.50', '/builder-blocked', HTML)).status, { timeout: 10_000 }).toBe(403);
  expect((await Visitor.visit('192.0.2.50', '/', HTML)).status, 'the rest of the site is untouched').toBe(200);
});

test('11. A 1-click rule on an Events row opens the builder on the route\'s own profile', async ({ page }) => {
  expect((await Visitor.visit('192.0.2.51', '/builder-test', HTML)).status, 'before the rule').toBe(200);

  await openConsole(page);
  await nav(page, 'Events');
  await page.getByPlaceholder(/Search IP/).fill('builder-test');
  const row = page.getByTestId('table-events').locator('tbody tr', { hasText: '/builder-test' }).first();
  await expect(row).toBeVisible();
  await row.getByRole('button', { name: 'Rule...' }).click();
  await page.getByRole('menuitem', { name: 'Block this path' }).click();

  await expect(page.getByRole('textbox', { name: /Active profile/ }), 'the route\'s profile, not "default"').toHaveValue('mysite');
  const dialog = page.getByRole('dialog');
  await expect(dialog.getByTestId('rule-summary')).toContainText('When the path matches /builder-test: Block (HTTP 403)');
  await dialog.getByRole('button', { name: 'Save rule' }).click();
  await saveAndApply(page);

  await expect.poll(async () => (await Visitor.visit('192.0.2.51', '/builder-test', HTML)).status, { timeout: 10_000 }).toBe(403);
  expect((await Visitor.visit('192.0.2.51', '/', HTML)).status, 'the rest of the site is untouched').toBe(200);
});

test('12. A Challenge rule from the builder really challenges, and keeps a verified crawler address allowed', async ({ page }) => {
  expect((await Visitor.visit('192.0.2.52', '/builder-challenge', HTML)).body, 'before the rule').toContain('origin ok');

  await openConsole(page);
  await nav(page, 'Profiles & rules');
  await page.getByRole('textbox').first().click();
  await page.getByRole('option', { name: 'mysite' }).click();
  await page.getByRole('button', { name: 'Add rule' }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByRole('textbox', { name: 'Condition 1 value' }).fill('/builder-challenge');
  await dialog.getByRole('radio', { name: /^Challenge/ }).check();
  await expect(dialog.getByRole('checkbox', { name: /Keep verified search/ }), 'on by default for a Challenge').toBeChecked();
  await dialog.getByRole('button', { name: 'Save rule' }).click();
  await saveAndApply(page);

  await expect.poll(async () => (await Visitor.visit('192.0.2.52', '/builder-challenge', HTML)).body, { timeout: 10_000 }).not.toContain('origin ok');
  expect((await Visitor.visit('192.0.2.52', '/builder-challenge', HTML)).status, 'the challenge, not the site').not.toBe(200);
  const crawler = await Visitor.visit(SAFELISTED, '/builder-challenge', HTML);
  expect(crawler.body, 'a safelisted crawler address still gets the site').toContain('origin ok');
  expect((await Visitor.visit('192.0.2.52', '/', HTML)).body, 'the rest of the site is untouched').toContain('origin ok');
});

test('13. The page is in the address: Back, Forward and Reload stay inside the Console, and the page itself is never cached', async ({ page }) => {
  const root = await page.request.get(consoleUrl());
  expect(root.headers()['cache-control'], 'index.html must be re-checked after an upgrade').toContain('no-cache');

  const hash = () => page.evaluate(() => window.location.hash);
  await openConsole(page);
  await expect.poll(hash, { message: 'a bare address becomes #overview' }).toBe('#overview');

  await nav(page, 'Events');
  await expect.poll(hash).toBe('#events');
  await nav(page, 'Protection');
  await page.getByRole('tab', { name: /IP lists & crawlers/ }).click();
  await expect.poll(hash).toBe('#protection/feeds');
  await expect(page.getByTestId('datacenter-action-mysite')).toBeVisible();

  await page.reload();
  await expect(page.getByRole('heading', { name: 'Aegis Console' })).toBeVisible();
  expect(await hash(), 'reload keeps the page and its tab').toBe('#protection/feeds');
  await expect(page.getByTestId('datacenter-action-mysite'), 'and shows IP lists & crawlers, not Overview').toBeVisible();

  await page.goBack();
  await expect.poll(hash).toBe('#events');
  await expect(page.getByTestId('table-events')).toBeVisible();
  await page.goBack();
  await expect.poll(hash).toBe('#overview');
  await expect(page.getByTestId('card-stopped')).toBeVisible();
  expect(page.url(), 'still in the Console').toContain(new URL(consoleUrl()).host);

  await page.goForward();
  await expect.poll(hash).toBe('#events');
  await expect(page.getByTestId('table-events')).toBeVisible();

  // A 1-click rule action is a step too: Back returns to the Events screen it started from.
  expect((await Visitor.visit('192.0.2.53', '/history-page', HTML)).status).toBe(200);
  await page.getByPlaceholder(/Search IP/).fill('history-page');
  const row = page.getByTestId('table-events').locator('tbody tr', { hasText: '/history-page' }).first();
  await expect(row).toBeVisible();
  await row.getByRole('button', { name: 'Rule...' }).click();
  await page.getByRole('menuitem', { name: 'Allow this path' }).click();
  await expect.poll(hash).toBe('#rules');
  await page.keyboard.press('Escape');
  await page.goBack();
  await expect.poll(hash).toBe('#events');
});

test('14. A Bot signature rule built in the guided builder blocks forged signatures, and leaves genuine ones alone', async ({ page }) => {
  const IP = '192.0.2.60';
  const status = (headers: Record<string, string>) => Visitor.visit(IP, '/', { ...HTML, ...headers }).then((r) => r.status);
  expect(await status(signedBot({ key: 'forged' })), 'a forged signature is only labelled until a rule acts on it').toBe(200);

  await openConsole(page);
  await nav(page, 'Profiles & rules');
  await page.getByRole('textbox').first().click();
  await page.getByRole('option', { name: 'mysite' }).click();
  await page.getByRole('button', { name: 'Add rule' }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('Condition 1 type').click();
  await page.getByRole('option', { name: 'Bot signature' }).click();
  await dialog.getByLabel('Condition 1 value').click();
  await page.getByRole('option', { name: 'Invalid signature (possible spoofing)' }).click();
  await dialog.getByRole('radio', { name: /^Block/ }).check();
  await expect(dialog.getByTestId('rule-summary')).toContainText('When the bot signature is invalid: Block (HTTP 403)');
  await dialog.getByRole('button', { name: 'Save rule' }).click();
  await saveAndApply(page);

  await expect.poll(() => status(signedBot({ key: 'forged' })), { timeout: 10_000 }).toBe(403);
  expect(await status(signedBot({ agent: 'https://wrong-directory.test' })), 'a signature from a directory nobody trusts is unknown, not invalid').toBe(200);
  expect(await status(signedBot({ age: 600 })), 'a genuine but stale signature is expired, not invalid').toBe(200);
  expect(await status(signedBot()), 'a genuine signature').toBe(200);
  expect(await status({}), 'a visitor with no signature').toBe(200);
});

test('15. Verified signed agents skip the datacenter challenge only when switched on, and forged ones never do', async ({ page }) => {
  // Scenario 1 turned the Datacenter action to Challenge on this profile.
  const body = (headers: Record<string, string>) => Visitor.visit(DATACENTER, '/', { ...HTML, ...headers }).then((r) => r.body);
  expect(await body(signedBot()), 'off by default: even a verified signed agent in a datacenter is challenged').not.toContain('origin ok');

  await openConsole(page);
  await nav(page, 'Protection');
  await page.getByRole('tab', { name: /Bot signatures/ }).click();
  await page.getByText('Let verified signed agents skip datacenter challenges', { exact: true }).click();
  await expect(page.getByTestId('wba-skip-datacenter')).toBeChecked();
  await saveAndApply(page);

  await expect.poll(() => body(signedBot()), { timeout: 10_000 }).toContain('origin ok');
  expect(await body(signedBot({ key: 'forged' })), 'forged signature').not.toContain('origin ok');
  expect(await body(signedBot({ agent: 'https://wrong-directory.test' })), 'untrusted signing directory').not.toContain('origin ok');
  expect(await body({}), 'no signature').not.toContain('origin ok');

  await page.getByRole('tab', { name: /IP lists & crawlers/ }).click();
  await expect(page.getByText(/Still allowed:.*verified signed bots from test-signed-bot/)).toBeVisible();
});
