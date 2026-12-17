// UI click -> API save -> real proxy decision -> UI numbers, on a NON-default profile ("mysite").
// The tests run in order and share one running Aegis, the way an operator changes one live site.
import { expect, test as base } from '@playwright/test';
import { gridRow, gridRows, nav, openColumns, openConsole, pinnedRight, rowActions, saveAndApply, statBefore, watchForErrors } from '../lib/console';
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
  await page.getByRole('tab', { name: /IP lists/ }).click();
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
  const preset = page.getByText('Agent endpoints', { exact: true }).locator('xpath=ancestor::*[contains(@class,"aegis-setting-row")][1]');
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
  for (const tab of ['Scoring & challenges', 'Rate limits', 'IP lists', 'Trap paths', 'Web firewall', 'Bot signatures']) {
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
  const dcRows = gridRows(page);
  await expect(dcRows.first()).toBeVisible();
  expect(await dcRows.count(), 'datacenter rows are listed').toBeGreaterThan(0);
  for (const text of await dcRows.allInnerTexts()) expect(text, 'every row is from a datacenter network').toContain('DC');

  await nav(page, 'Overview');
  await page.getByTestId('card-stopped').click();
  await expect(page.getByRole('radio', { name: 'Stopped' }), 'the Stopped filter is on').toBeChecked();
  const stopped = gridRows(page);
  await expect(stopped.first()).toBeVisible();
  expect(await stopped.count(), 'stopped rows are listed').toBeGreaterThan(0);
  for (const text of await stopped.allInnerTexts()) expect(text, 'no allowed request is listed as stopped').not.toMatch(/\ballow\b/i);

  await nav(page, 'Overview');
  await page.getByTestId('card-challenged').click();
  await expect(page.getByRole('radio', { name: 'Challenged' })).toBeChecked();
  for (const text of await gridRows(page).allInnerTexts()) expect(text).toMatch(/challenge/i);
});

test('9. The Events grid fits 1280px with the IP up front, lists every column at once, and keeps the choices after a reload', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  expect((await Visitor.visit('192.0.2.41', '/ua-page', { ...HTML, 'user-agent': CHROME_UA, 'accept-language': 'fr-CA,fr;q=0.8' })).status).toBe(200);
  await Visitor.visit(DATACENTER, '/ua-tags', HTML);

  await openConsole(page);
  await nav(page, 'Events');
  const table = page.getByTestId('table-events');
  await expect(gridRows(page).first()).toBeVisible();
  const overflow = await table.locator('.ag-body-horizontal-scroll-viewport').evaluate((el) => ({ scroll: el.scrollWidth, client: el.clientWidth }));
  expect(overflow.scroll, 'no sideways scroll by default at 1280px').toBeLessThanOrEqual(overflow.client + 1);
  await expect(table.locator('.ag-header-cell[col-id="ip"]'), 'the IP is a default column').toBeVisible();
  expect(await pinnedRight(page), 'Ban and Rule sit pinned on the right').toEqual(['ban', 'rule']);
  const topScroll = table.locator('.aegis-grid-topscroll');
  await expect(topScroll, 'no top scrollbar while everything fits').toBeHidden();

  // Every column is listed in the open picker, with nothing to scroll to.
  const picker = await openColumns(page);
  await expect(page.getByRole('button', { name: 'Columns (8/' }), 'the button counts the shown columns').toBeVisible();
  for (const name of ['IP', 'User-Agent', 'Tags', 'Profile', 'Language', 'Status', 'Browser', 'Platform']) {
    await expect(picker.getByText(name, { exact: true }), `${name} is listed without scrolling`).toBeInViewport();
  }
  for (const group of ['Network & Client', 'Request', 'Response', 'Decision & Signals']) await expect(picker.getByText(group, { exact: true })).toBeVisible();
  for (const name of ['Show all', 'Defaults', 'Reset layout']) await expect(picker.getByRole('button', { name })).toBeVisible();

  // A column you turn on shows up where you can see it, not somewhere off to the right.
  await picker.getByRole('checkbox', { name: 'Status', exact: true }).check();
  await expect(table.locator('.ag-header-cell[col-id="status"]'), 'the picked column is on screen').toBeInViewport({ ratio: 0.9 });
  for (const name of ['Profile', 'Tags', 'Language', 'Browser', 'Platform', 'User-Agent']) await picker.getByRole('checkbox', { name, exact: true }).check();
  await page.keyboard.press('Escape');
  await expect(table.locator('.ag-header-cell[col-id="user_agent"]'), 'the last picked column is on screen').toBeInViewport({ ratio: 0.9 });

  // Now wider than the page: a scrollbar above the header too, moving with the one at the bottom.
  await expect(topScroll, 'a top scrollbar once the columns are wider than the table').toBeVisible();
  const time = table.locator('.ag-header-cell[col-id="time"]');
  const bottomLeft = () => table.locator('.ag-body-horizontal-scroll-viewport').evaluate((el) => Math.round(el.scrollLeft));
  const topBox = (await topScroll.boundingBox())!;
  const bottomBox = (await table.locator('.ag-body-horizontal-scroll-viewport').boundingBox())!;
  expect(Math.abs(topBox.width - bottomBox.width), 'the top bar is as wide as the bottom one').toBeLessThan(2);
  const scrollTop = (where: 'start' | 'end') => topScroll.evaluate((el, w) => el.scrollTo({ left: w === 'end' ? el.scrollWidth : 0 }), where);
  await scrollTop('start');
  await expect(time).toBeInViewport({ ratio: 0.9 });
  await scrollTop('end');
  await expect(time, 'scrolling the top bar to the end moves the columns').not.toBeInViewport();
  await expect.poll(bottomLeft, 'and the bottom bar with them').toBeGreaterThan(100);
  await scrollTop('start');
  await expect(time, 'scrolling the top bar back shows the first column').toBeInViewport({ ratio: 0.9 });
  await expect.poll(bottomLeft, 'and moves the bottom bar back too').toBe(0);

  // Scrolling sideways moves smoothly one way: the two bars must not pull each other back (that strobes).
  const body = table.locator('.ag-grid-viewport');
  await body.evaluate((el) => {
    const w = window as unknown as { __xs: number[] };
    w.__xs = [];
    const tick = () => {
      w.__xs.push(el.scrollLeft);
      if (w.__xs.length < 90) requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  });
  const bodyBox = (await body.boundingBox())!;
  await page.mouse.move(bodyBox.x + bodyBox.width / 2, bodyBox.y + 60);
  for (let i = 0; i < 12; i++) {
    await page.mouse.wheel(40, 0);
    await page.waitForTimeout(16);
  }
  await expect.poll(() => page.evaluate(() => (window as unknown as { __xs: number[] }).__xs.length)).toBe(90);
  const xs = await page.evaluate(() => (window as unknown as { __xs: number[] }).__xs);
  const backward = xs.slice(1).some((x, i) => x < xs[i] - 2);
  expect(backward, `sideways scroll never jumps back (${xs.map(Math.round).join(',')})`).toBe(false);
  expect(xs[xs.length - 1], 'and it did scroll').toBeGreaterThan(100);
  await scrollTop('start');

  const showsColumns = async () => {
    await page.getByPlaceholder(/Search IP/).fill('ua-page');
    const row = gridRow(page, 'events', '/ua-page');
    await expect(row).toBeVisible();
    const text = await row.innerText();
    expect(text, 'status').toContain('200');
    expect(text, 'browser parsed from the User-Agent').toContain('Chrome');
    expect(text, 'platform parsed from the User-Agent').toContain('Linux');
    expect(text, 'profile of the route').toContain('mysite');
    expect(text, 'the first language tag').toContain('fr-CA');
    await expect(row.getByText(CHROME_UA)).toBeVisible();
    expect(await pinnedRight(page), 'Ban and Rule stay pinned with the extra columns on').toEqual(['ban', 'rule']);
    const actions = rowActions(row);
    await expect(actions.getByRole('button', { name: /^Ban / }), 'Ban is still reachable').toBeVisible();
    await expect(actions.getByRole('button', { name: 'Rule...' }), 'Rule is still reachable').toBeVisible();

    await page.getByPlaceholder(/Search IP/).fill('ua-tags');
    await expect(gridRow(page, 'events', '/ua-tags'), 'a signal tag that fired, drawn as a badge').toContainText('feed:datacenter');
  };
  await showsColumns();

  await page.reload();
  await expect(page.getByRole('heading', { name: 'Aegis Console' })).toBeVisible();
  // Reload keeps the page (#events), so there is no need to click Events again.
  await expect(table).toBeVisible();
  await showsColumns();
  await expect(page.getByRole('button', { name: 'Columns (15/' }), 'the picked columns are remembered').toBeVisible();

  // Reset layout puts the table back.
  await (await openColumns(page)).getByRole('button', { name: 'Reset layout' }).click();
  await page.keyboard.press('Escape');
  await expect(page.getByRole('button', { name: 'Columns (8/' })).toBeVisible();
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
  const row = gridRow(page, 'events', '/builder-test');
  await expect(row).toBeVisible();
  await rowActions(row).getByRole('button', { name: 'Rule...' }).click();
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
  await page.getByRole('tab', { name: /IP lists/ }).click();
  await expect.poll(hash).toBe('#protection/feeds');
  await expect(page.getByTestId('datacenter-action-mysite')).toBeVisible();

  await page.reload();
  await expect(page.getByRole('heading', { name: 'Aegis Console' })).toBeVisible();
  expect(await hash(), 'reload keeps the page and its tab').toBe('#protection/feeds');
  await expect(page.getByTestId('datacenter-action-mysite'), 'and shows IP lists, not Overview').toBeVisible();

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
  const row = gridRow(page, 'events', '/history-page');
  await expect(row).toBeVisible();
  await rowActions(row).getByRole('button', { name: 'Rule...' }).click();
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
  await page.getByTestId('wba-skip-datacenter').locator('xpath=ancestor::*[contains(@class,"aegis-setting-row")][1]').locator('.mantine-Switch-track').click();
  await expect(page.getByTestId('wba-skip-datacenter')).toBeChecked();
  await saveAndApply(page);

  await expect.poll(() => body(signedBot()), { timeout: 10_000 }).toContain('origin ok');
  expect(await body(signedBot({ key: 'forged' })), 'forged signature').not.toContain('origin ok');
  expect(await body(signedBot({ agent: 'https://wrong-directory.test' })), 'untrusted signing directory').not.toContain('origin ok');
  expect(await body({}), 'no signature').not.toContain('origin ok');

  await page.getByRole('tab', { name: /IP lists/ }).click();
  await expect(page.getByText(/Always bypassed by:.*verified signed bots \(test-signed-bot\)/)).toBeVisible();
});

interface CanonicalEvent {
  kind: string;
  path?: string;
  profile?: string;
  protocol?: string;
  verified?: boolean;
  tags?: string[];
  http_proto?: string;
  accept_language?: string;
  sec_fetch_site?: string;
  sec_fetch_mode?: string;
  mcp_method?: string;
  mcp_tool?: string;
  request_bytes?: number;
}
const eventFor = async (path: string) => (await adminJSON<{ events: CanonicalEvent[] }>('/api/v1/events?limit=500')).events.reverse().find((e) => e.path === path);

test('16. Events carry how the request was routed and judged, and the recorded request details', async ({ page }) => {
  // A web request from a datacenter address: the language header is reduced to its first tag.
  await Visitor.visit(DATACENTER, '/canonical-fields', { ...HTML, 'accept-language': 'de-DE,de;q=0.9,en;q=0.8', 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate' });
  await expect.poll(() => eventFor('/canonical-fields')).toBeTruthy();
  const web = (await eventFor('/canonical-fields'))!;
  expect(web, 'routed and judged').toMatchObject({ profile: 'mysite', protocol: 'web' });
  expect(web.verified, 'a datacenter address proves nothing').toBeFalsy();
  expect(web.tags, 'the datacenter feed fired').toContain('feed:datacenter');
  expect(web, 'request details').toMatchObject({ http_proto: 'HTTP/1.1', accept_language: 'de-DE', sec_fetch_site: 'cross-site', sec_fetch_mode: 'navigate' });

  // An MCP tools/call from an allowed address: the JSON-RPC method and tool are recorded, not the body.
  const caller = await Visitor.from(SAFELISTED);
  try {
    expect((await caller.postJSON('/mcp', { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'search_deals', arguments: { secret: 'do-not-store' } } })).status()).toBe(200);
  } finally {
    await caller.dispose();
  }
  await expect.poll(() => eventFor('/mcp')).toBeTruthy();
  const mcp = (await eventFor('/mcp'))!;
  expect(mcp).toMatchObject({ profile: 'mysite', protocol: 'mcp', mcp_method: 'tools/call', mcp_tool: 'search_deals' });
  expect(mcp.request_bytes, 'the declared size').toBeGreaterThan(0);
  expect(JSON.stringify(mcp), 'never the body').not.toContain('do-not-store');

  // The details drawer shows them.
  await openConsole(page);
  await nav(page, 'Events');
  await page.getByPlaceholder(/Search IP/).fill('canonical-fields');
  await gridRow(page, 'events', '/canonical-fields').click();
  const drawer = page.getByRole('dialog');
  await expect(drawer).toContainText('profile mysite');
  await expect(drawer).toContainText('feed:datacenter');
  await expect(drawer).toContainText('language de-DE');
  await expect(drawer).toContainText('fetch cross-site/navigate');
});

test('17. A column dragged to a new place and resized keeps its place and width after a reload; a header filter narrows the rows', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  expect((await Visitor.visit('192.0.2.61', '/grid-keep-a', HTML)).status).toBe(200);
  expect((await Visitor.visit('192.0.2.62', '/grid-keep-b', HTML)).status).toBe(200);
  await openConsole(page);
  await nav(page, 'Events');
  await page.getByPlaceholder(/Search IP/).fill('grid-keep');
  const table = page.getByTestId('table-events');
  const header = (col: string) => table.locator(`.ag-header-cell[col-id="${col}"]`);
  // The grid places header cells by position, not by their order in the page, so read them left to right.
  const order = async () =>
    (await table.locator('.ag-header-cell[col-id]').evaluateAll((els) => els.map((e) => ({ id: e.getAttribute('col-id'), x: e.getBoundingClientRect().x })).sort((a, b) => a.x - b.x).map((c) => c.id))).filter(
      (c) => c !== 'ban' && c !== 'rule',
    );
  await expect(gridRows(page)).toHaveCount(2);
  expect((await order()).slice(0, 5), 'starts as Time, Who, Outcome, Host, Path').toEqual(['time', 'entity', 'outcome', 'host', 'path']);

  // Drag Path in front of Host.
  const from = (await header('path').boundingBox())!;
  const to = (await header('host').boundingBox())!;
  await page.mouse.move(from.x + from.width / 2, from.y + from.height / 2);
  await page.mouse.down();
  await page.mouse.move(to.x + 12, to.y + to.height / 2, { steps: 12 });
  await page.mouse.up();
  await expect.poll(async () => (await order()).slice(0, 5), 'Path moved in front of Host').toEqual(['time', 'entity', 'outcome', 'path', 'host']);

  // The move is animated: wait until the header has stopped before reaching for its edge.
  let lastX = -1;
  await expect
    .poll(async () => {
      const x = (await header('path').boundingBox())!.x;
      const still = x === lastX;
      lastX = x;
      return still;
    }, { intervals: [250] })
    .toBe(true);

  // Make the Path column wider with its edge handle.
  const before = (await header('path').boundingBox())!.width;
  const edge = (await header('path').locator('.ag-header-cell-resize').boundingBox())!;
  await page.mouse.move(edge.x + edge.width / 2, edge.y + edge.height / 2);
  await page.mouse.down();
  await page.mouse.move(edge.x + 90, edge.y + edge.height / 2, { steps: 8 });
  await page.mouse.up();
  await expect.poll(async () => (await header('path').boundingBox())!.width, 'Path is wider').toBeGreaterThan(before + 40);
  const wide = (await header('path').boundingBox())!.width;

  await page.reload();
  await expect(page.getByRole('heading', { name: 'Aegis Console' })).toBeVisible();
  await expect(gridRows(page).first()).toBeVisible();
  expect((await order()).slice(0, 5), 'the new order is remembered').toEqual(['time', 'entity', 'outcome', 'path', 'host']);
  expect(Math.abs((await header('path').boundingBox())!.width - wide), 'and the new width').toBeLessThan(6);

  // A header filter narrows the rows to the ones that match.
  await page.getByPlaceholder(/Search IP/).fill('grid-keep');
  await expect(gridRows(page)).toHaveCount(2);
  await header('path').locator('.ag-header-cell-filter-button').click();
  await page.getByRole('textbox', { name: /Filter Value/i }).first().fill('keep-b');
  await expect(gridRows(page), 'only the matching row stays').toHaveCount(1);
  await expect(gridRows(page).first()).toContainText('/grid-keep-b');
  await page.keyboard.press('Escape');

  // Put the layout back so no other test sees it.
  await (await openColumns(page)).getByRole('button', { name: 'Reset layout' }).click();
  await page.keyboard.press('Escape');
  await expect.poll(async () => (await order()).slice(0, 5), 'Reset layout restores the order').toEqual(['time', 'entity', 'outcome', 'host', 'path']);
  await expect(gridRows(page), 'and clears the filter').toHaveCount(2);
});

test('18. A narrow page cuts long table values short; no cell grows its own scrollbar', async ({ page }) => {
  await page.setViewportSize({ width: 1024, height: 800 });
  await openConsole(page);
  for (const [menu, table] of [['Routes', 'routes'], ['Events', 'events']] as const) {
    await nav(page, menu);
    await expect(gridRows(page, table).first()).toBeVisible();
    const scrolling = await page.getByTestId(`table-${table}`).evaluate((grid) =>
      [...grid.querySelectorAll('.ag-cell *')]
        .filter((el) => ['auto', 'scroll'].includes(getComputedStyle(el).overflowX) && el.scrollWidth > el.clientWidth + 1)
        .map((el) => el.textContent),
    );
    expect(scrolling, `${menu}: values with a scrollbar of their own`).toEqual([]);
  }
});

test('19. Faked input on the challenge page is noticed; a visitor who touches nothing is not', async ({ browser, page }) => {
  type SolvedEvent = { kind: string; client_ip?: string; reason?: string };
  const solve = async (ip: string, fake: boolean): Promise<string> => {
    const ctx = await browser.newContext({ extraHTTPHeaders: { 'x-forwarded-for': ip } });
    if (fake) {
      // What a careless bot does: move the "mouse" by dispatching events from a script.
      await ctx.addInitScript(() => {
        let i = 0;
        const t = setInterval(() => {
          window.dispatchEvent(new PointerEvent('pointermove', { clientX: 10 + 5 * i, clientY: 10, pointerType: 'mouse' }));
          if (++i > 20) clearInterval(t);
        }, 5);
      });
    }
    const visitor = await ctx.newPage();
    const answered = visitor.waitForResponse((r) => r.url().includes('/verify'), { timeout: 45_000 });
    await visitor.goto(`http://${SITE}:${state().proxyPort}/interaction-${fake ? 'fake' : 'still'}`);
    expect((await answered).status(), 'observe never refuses the answer').toBeLessThan(400);
    await ctx.close();
    let reason = '';
    await expect
      .poll(async () => {
        const { events } = await adminJSON<{ events: SolvedEvent[] }>('/api/v1/events?limit=500');
        reason = events.find((e) => e.kind === 'challenge.solved' && e.client_ip === ip)?.reason ?? '';
        return reason !== '';
      }, { timeout: 15_000 })
      .toBe(true);
    return reason;
  };
  expect(await solve('198.51.100.21', false), 'no input is never held against a visitor').not.toContain('interaction-observed');
  expect(await solve('198.51.100.22', true), 'scripted events are noticed').toMatch(/interaction-observed:[a-z_,]*untrusted_events/);

  // The Console shows the setting with what is and is not collected.
  await openConsole(page);
  await nav(page, 'Protection');
  await page.getByRole('tab', { name: /Scoring & challenges/ }).click();
  const card = page.getByTestId('interaction-check');
  await expect(card.getByText('Scripted-input detection')).toBeVisible();
  await expect(card.getByText(/no coordinates or keystrokes are stored/)).toBeVisible();
});

test('20. Hold mode: a flagged visitor presses and holds to get through; a scripted press does not', async ({ browser, page }) => {
  // Console: set Faked-input detection to Hold, the way an operator would.
  await openConsole(page);
  await nav(page, 'Protection');
  await page.getByRole('tab', { name: /Scoring & challenges/ }).click();
  const card = page.getByTestId('interaction-check');
  await card.getByText('Hold', { exact: true }).click();
  await expect(page.getByTestId('hold-time'), 'one shared hold setting').toHaveCount(1);
  await expect(page.getByTestId('hold-time')).toBeVisible();
  await saveAndApply(page);

  // A careless bot fakes pointer moves while the first page works, so it is sent to the hold step.
  const visit = async (ip: string, path: string) => {
    const ctx = await browser.newContext({ extraHTTPHeaders: { 'x-forwarded-for': ip } });
    await ctx.addInitScript(() => {
      if (location.pathname.endsWith('/verify')) return; // the hold page: only the first page fakes moves
      let i = 0;
      const t = setInterval(() => {
        window.dispatchEvent(new PointerEvent('pointermove', { clientX: 10 + 5 * i, clientY: 10, pointerType: 'mouse' }));
        if (++i > 20) clearInterval(t);
      }, 5);
    });
    const visitor = await ctx.newPage();
    await visitor.goto(`http://${SITE}:${state().proxyPort}${path}`);
    const hold = visitor.getByRole('button', { name: 'Press and hold' });
    await expect(hold, 'the flagged visitor gets the hold step, not the site').toBeVisible({ timeout: 45_000 });
    return { ctx, visitor, hold };
  };
  const reasonFor = async (ip: string, kind: string, like: RegExp) => {
    let reason = '';
    await expect
      .poll(async () => {
        const { events } = await adminJSON<{ events: { kind: string; client_ip?: string; reason?: string }[] }>('/api/v1/events?limit=500');
        reason = events.find((e) => e.kind === kind && e.client_ip === ip && like.test(e.reason ?? ''))?.reason ?? '';
        return reason;
      }, { timeout: 15_000 })
      .not.toBe('');
    return reason;
  };

  // A real (trusted) press held for the whole time passes.
  const real = await visit('198.51.100.23', '/hold-real');
  const box = (await real.hold.boundingBox())!;
  await real.visitor.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
  await real.visitor.mouse.down();
  await real.visitor.waitForTimeout(2300);
  await real.visitor.mouse.up();
  await expect(real.visitor, 'held long enough: on to the site').toHaveURL(/\/hold-real$/, { timeout: 15_000 });
  await real.ctx.close();
  expect(await reasonFor('198.51.100.23', 'challenge.issued', /stepup/), 'sent to the hold step').toMatch(/^interaction-stepup:.*untrusted_events/);
  expect(await reasonFor('198.51.100.23', 'challenge.solved', /hold/), 'passed it').toMatch(/^stepup:hold/);

  // Keyboard: holding Space on the focused button works the same.
  const keys = await visit('198.51.100.25', '/hold-keys');
  await keys.hold.focus();
  await keys.visitor.keyboard.down(' ');
  await keys.visitor.waitForTimeout(2300);
  await keys.visitor.keyboard.up(' ');
  await expect(keys.visitor, 'held with the keyboard: on to the site').toHaveURL(/\/hold-keys$/, { timeout: 15_000 });
  await keys.ctx.close();

  // A script "pressing" the button sends untrusted events: the page never counts them as a hold.
  const fake = await visit('198.51.100.24', '/hold-fake');
  await fake.hold.evaluate((b) => b.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true })));
  await fake.visitor.waitForTimeout(2500);
  await expect(fake.hold, 'a scripted press is not a hold').toBeEnabled();
  await expect(fake.visitor).not.toHaveURL(/\/hold-fake$/);
  await fake.ctx.close();

  // The Overview shows the check asking to hold, and the hold step among the defences.
  await nav(page, 'Overview');
  await expect(page.getByText('Step-up: Hold').first()).toBeVisible();
  await expect(page.getByText('Press and Hold / Code')).toBeVisible({ timeout: 15_000 });

  // Put Observe back for any later test.
  await nav(page, 'Protection');
  await page.getByRole('tab', { name: /Scoring & challenges/ }).click();
  await card.getByText('Watch only', { exact: true }).click();
  await saveAndApply(page);
});

test('21. Code step: the Console offers it after a failed hold; the page shows a picture and a recording, and wrong codes run out', async ({ browser, page }) => {
  await openConsole(page);
  await nav(page, 'Protection');
  await page.getByRole('tab', { name: /Scoring & challenges/ }).click();
  const card = page.getByTestId('interaction-check');
  await card.getByText('Hold', { exact: true }).click();
  const hold = page.getByTestId('hold-step');
  await expect(hold.getByText('If hold fails')).toBeVisible();
  await expect(hold.getByText('Six-digit code', { exact: true })).toBeVisible();
  await card.getByText('Watch only', { exact: true }).click();
  await saveAndApply(page);

  // The self-test address sends anyone to the code, so the page can be checked in a real browser.
  const ctx = await browser.newContext({ extraHTTPHeaders: { 'x-forwarded-for': '198.51.100.26' } });
  const visitor = await ctx.newPage();
  await visitor.goto(`http://${SITE}:${state().proxyPort}/.well-known/aegis/test?kind=code`);
  await expect(visitor.getByRole('heading', { name: 'Type the code' })).toBeVisible({ timeout: 45_000 });
  const picture = visitor.getByRole('img', { name: /six-digit code/ });
  await expect(picture).toBeVisible();
  expect(await picture.evaluate((img: HTMLImageElement) => img.complete && img.naturalWidth), 'the picture loads').toBe(240);
  const audio = visitor.locator('audio');
  await expect(audio).toBeVisible();
  expect(
    await audio.evaluate((a: HTMLAudioElement) => new Promise<number>((done) => { a.preload = 'auto'; a.onloadedmetadata = () => done(a.duration); a.onerror = () => done(-1); a.load(); })),
    'the recording loads and lasts a few seconds',
  ).toBeGreaterThan(3);

  // Three wrong codes: a new code after each of the first two, then a refusal.
  for (const attempt of [1, 2, 3]) {
    await visitor.getByRole('textbox', { name: 'Code' }).fill('000000');
    const answered = visitor.waitForResponse((r) => r.url().includes('/verify') && r.request().method() === 'POST');
    await visitor.getByRole('button', { name: 'Continue' }).click();
    const res = await answered;
    if (attempt < 3) {
      await expect(visitor.getByRole('alert')).toContainText('That wasn');
    } else {
      expect(res.status(), 'out of tries').toBe(403);
    }
  }
  await ctx.close();
});

test('22. First step Code: a flagged visitor goes straight to the code, set in the Console', async ({ browser, page }) => {
  await openConsole(page);
  await nav(page, 'Protection');
  await page.getByRole('tab', { name: /Scoring & challenges/ }).click();
  const card = page.getByTestId('interaction-check');
  await card.getByText('Hold', { exact: true }).click();
  const step = page.getByTestId('hold-step');
  await step.getByTestId('first-step').getByText('Code', { exact: true }).click();
  await expect(step.getByText('Hold duration (seconds)'), 'no hold time when the hold is skipped').toHaveCount(0);
  await expect(step.getByText('If hold fails')).toHaveCount(0);
  await expect(card.getByText('Code', { exact: true }), 'the mode is named after the step').toBeVisible();
  await saveAndApply(page);

  // A careless bot fakes pointer moves on the first page: it gets the code, never the hold button.
  const ctx = await browser.newContext({ extraHTTPHeaders: { 'x-forwarded-for': '198.51.100.27' } });
  await ctx.addInitScript(() => {
    if (location.pathname.endsWith('/verify')) return;
    let i = 0;
    const t = setInterval(() => {
      window.dispatchEvent(new PointerEvent('pointermove', { clientX: 10 + 5 * i, clientY: 10, pointerType: 'mouse' }));
      if (++i > 20) clearInterval(t);
    }, 5);
  });
  const visitor = await ctx.newPage();
  await visitor.goto(`http://${SITE}:${state().proxyPort}/code-first`);
  await expect(visitor.getByRole('heading', { name: 'Type the code' })).toBeVisible({ timeout: 45_000 });
  await expect(visitor.getByRole('button', { name: 'Press and hold' })).toHaveCount(0);
  await ctx.close();
  await expect
    .poll(async () => {
      const { events } = await adminJSON<{ events: { kind: string; client_ip?: string; reason?: string }[] }>('/api/v1/events?limit=500');
      return events.find((e) => e.kind === 'challenge.issued' && e.client_ip === '198.51.100.27' && /stepup/.test(e.reason ?? ''))?.reason ?? '';
    }, { timeout: 15_000 })
    .toMatch(/^interaction-stepup-code:.*untrusted_events/);

  // Put the hold first and Observe back.
  await step.getByTestId('first-step').getByText('Press & hold', { exact: true }).click();
  await card.getByText('Watch only', { exact: true }).click();
  await saveAndApply(page);
});

test('23. Right-clicking an Events row opens full Allow/Challenge/Block actions and Block this IP blocks live traffic', async ({ page }) => {
  const TARGET_IP = '192.0.2.91';
  const OTHER_IP = '192.0.2.92';
  expect((await Visitor.visit(TARGET_IP, '/ctx-menu-test', { ...HTML, 'user-agent': 'CtxBot/1.0' })).status).toBe(200);

  await openConsole(page);
  await nav(page, 'Events');
  await page.getByPlaceholder(/Search IP/).fill('ctx-menu-test');
  const row = gridRow(page, 'events', '/ctx-menu-test');
  await expect(row).toBeVisible();

  await row.locator('[role="gridcell"]').first().click({ button: 'right' });
  const menu = page.getByRole('menu', { name: 'Row actions' });
  await expect(menu).toBeVisible();
  const box = await menu.boundingBox();
  const vp = page.viewportSize()!;
  expect(box && box.y >= 8 && box.y + box.height <= vp.height - 8, `context menu must stay fully inside viewport (box=${JSON.stringify(box)}, vp=${JSON.stringify(vp)})`).toBe(true);
  await expect(menu.getByRole('menuitem', { name: 'Allow this IP' })).toBeVisible();
  await expect(menu.getByRole('menuitem', { name: 'Challenge this IP' })).toBeVisible();
  await expect(menu.getByRole('menuitem', { name: 'Block this IP' })).toBeVisible();
  await expect(menu.getByRole('menuitem', { name: 'Allow this User-Agent' })).toBeVisible();
  await expect(menu.getByRole('radiogroup').getByText('Permanent', { exact: true }), 'a duration choice, Permanent = a rule').toBeVisible();

  await menu.getByRole('menuitem', { name: 'Block this IP' }).click();
  await expect(page.getByRole('textbox', { name: /Active profile/ })).toHaveValue('mysite');
  const dialog = page.getByRole('dialog');
  await expect(dialog.getByTestId('rule-summary')).toContainText(`When the IP is ${TARGET_IP}: Block (HTTP 403)`);
  await dialog.getByRole('button', { name: 'Save rule' }).click();
  await saveAndApply(page);

  await expect.poll(async () => (await Visitor.visit(TARGET_IP, '/ctx-menu-test', HTML)).status, { timeout: 10_000 }).toBe(403);
  expect((await Visitor.visit(OTHER_IP, '/ctx-menu-test', HTML)).status, 'other IPs are unaffected').toBe(200);
});

test('24. A Tag-only policy rule stamps emit_tag on live traffic and appears in Events Watched and ?tag=', async ({ page }) => {
  await openConsole(page);
  await nav(page, 'Profiles & rules');
  await page.getByRole('textbox').first().click();
  await page.getByRole('option', { name: 'mysite' }).click();
  await page.getByRole('button', { name: 'Add rule' }).click();

  const dialog = page.getByRole('dialog');
  await dialog.getByRole('textbox', { name: 'Condition 1 value' }).fill('/emit-tag-probe');
  await dialog.getByRole('radio', { name: /Tag only \(Watch\)/ }).check();
  await dialog.getByPlaceholder('custom:webmcp').fill('custom:webmcp');
  await expect(dialog.getByTestId('rule-summary')).toContainText('Tag only (watch) as "custom:webmcp"');
  await dialog.getByRole('button', { name: 'Save rule' }).click();
  await saveAndApply(page);

  // Live traffic hits the rule: allowed (200) with custom:webmcp stamped on the event.
  const visitorIP = '192.0.2.95';
  expect((await Visitor.visit(visitorIP, '/emit-tag-probe', HTML)).status).toBe(200);

  await expect
    .poll(async () => {
      const { events } = await adminJSON<{ events: CanonicalEvent[] }>('/api/v1/events?tag=custom:webmcp&outcome=watched');
      return events.some((e) => e.path === '/emit-tag-probe' && (e.tags ?? []).includes('custom:webmcp'));
    }, { timeout: 10_000 })
    .toBe(true);

  await nav(page, 'Events');
  await page.getByText('1h', { exact: true }).click();
  await page.getByPlaceholder(/Search IP/).fill('tag:custom:webmcp');
  await expect(gridRow(page, 'events', '/emit-tag-probe')).toBeVisible({ timeout: 10_000 });
});

test('25. Events server-side IP/CIDR search finds subnet peers and 1-click Ban subnet blocks rotated IPv6 addresses', async ({ page }) => {
  const IP1 = '2001:db8:42:1::10';
  const IP2 = '2001:db8:42:1::20';
  const IP3_ROTATED = '2001:db8:42:1::99';
  const OUTSIDE = '2001:db8:99::1';

  expect((await Visitor.visit(IP1, '/subnet-peer-1', HTML)).status).toBe(200);
  expect((await Visitor.visit(IP2, '/subnet-peer-2', HTML)).status).toBe(200);
  expect((await Visitor.visit(OUTSIDE, '/subnet-outside', HTML)).status).toBe(200);

  // Server-side CIDR search returns both subnet peers and excludes the outside address.
  await expect
    .poll(async () => {
      const { events } = await adminJSON<{ events: { path?: string }[] }>('/api/v1/events?ip=2001:db8:42:1::/64');
      const paths = events.map((e) => e.path);
      return paths.includes('/subnet-peer-1') && paths.includes('/subnet-peer-2') && !paths.includes('/subnet-outside');
    }, { timeout: 10_000 })
    .toBe(true);

  // Search CIDR in Events 1h history, then right-click -> Ban subnet (24h).
  await openConsole(page);
  await nav(page, 'Events');
  await page.getByText('1h', { exact: true }).click();
  await page.getByPlaceholder(/Search IP/).fill('2001:db8:42:1::/64');
  const row1 = gridRow(page, 'events', '/subnet-peer-1');
  await expect(row1).toBeVisible({ timeout: 10_000 });
  await expect(gridRow(page, 'events', '/subnet-peer-2')).toBeVisible();
  await expect(gridRow(page, 'events', '/subnet-outside')).toHaveCount(0);

  await row1.locator('[role="gridcell"]').first().click({ button: 'right' });
  const menu = page.getByRole('menu', { name: 'Row actions' });
  await expect(menu).toBeVisible();
  await menu.getByRole('radiogroup').getByText('24h', { exact: true }).click();
  await menu.getByRole('menuitem', { name: 'Block this subnet for 24 hours' }).click();

  // A rotated IPv6 address in the same subnet is immediately blocked (403); outside stays 200.
  await expect.poll(async () => (await Visitor.visit(IP3_ROTATED, '/subnet-rotated', HTML)).status, { timeout: 10_000 }).toBe(403);
  expect((await Visitor.visit(OUTSIDE, '/subnet-outside-after', HTML)).status).toBe(200);
});

test('26. Datacenter action Block (403) denies datacenter addresses outright while keeping safelisted crawlers allowed', async ({ page }) => {
  await openConsole(page);
  await nav(page, 'Protection');
  await page.getByRole('tab', { name: /IP lists/ }).click();
  await page.getByTestId('datacenter-action-mysite').getByText('Block (403)').click();
  await saveAndApply(page);

  await expect
    .poll(async () => {
      const r = await Visitor.visit(DATACENTER, '/dc-block-check', HTML);
      return r.status === 403 && !r.body.includes('/.well-known/aegis/verify') && !r.body.includes('origin ok');
    }, { timeout: 10_000 })
    .toBe(true);
  const good = await Visitor.visit(SAFELISTED, '/dc-block-check', HTML);
  expect(good.status, 'safelisted crawler stays allowed under datacenter-deny').toBe(200);
  expect(good.body).toContain('origin ok');

  // Restore Challenge (PoW) so preset switching cleanly swaps back to the challenge page.
  await page.getByTestId('datacenter-action-mysite').getByText('Challenge (PoW)').click();
  await saveAndApply(page);
  await expect
    .poll(async () => (await Visitor.visit(DATACENTER, '/dc-challenge-restored', HTML)).body, { timeout: 10_000 })
    .toContain('/.well-known/aegis/verify');
});

test('27. A one-hour User-Agent challenge set on Bans & blocks reaches the proxy, refuses Allow, and can be removed', async ({ page }) => {
  const IP = '192.0.2.60';
  const BOT = { ...HTML, 'user-agent': 'Mozilla/5.0 (compatible; E2EScopeBot/1.0)' };
  expect((await Visitor.visit(IP, '/ua-scope', BOT)).body, 'before the decision').toContain('origin ok');

  await openConsole(page);
  await nav(page, 'Bans & blocks');
  await page.getByRole('button', { name: 'Add', exact: true }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByRole('textbox').first().click();
  await page.getByRole('option', { name: 'User-Agent contains' }).click();
  await expect(dialog.getByRole('radio', { name: 'Allow' }), 'anyone can send a User-Agent, so it cannot be allowed').toBeDisabled();
  await dialog.getByPlaceholder('Applebot').fill('e2escopebot');
  await dialog.getByRole('radiogroup').first().getByText('Challenge', { exact: true }).click();
  await dialog.getByRole('radiogroup').nth(1).getByText('1 hour', { exact: true }).click();
  await expect(dialog.getByRole('radio', { name: 'Challenge' })).toBeChecked();
  await dialog.getByRole('button', { name: 'Challenge', exact: true }).click();

  await expect.poll(async () => (await Visitor.visit(IP, '/ua-scope', BOT)).body, { timeout: 10_000 }).toContain('/.well-known/aegis/verify');
  expect((await Visitor.visit(IP, '/ua-scope', HTML)).body, 'another User-Agent from the same address').toContain('origin ok');

  const row = gridRow(page, 'decisions', 'e2escopebot');
  await expect(row).toContainText('Challenge');
  await expect(row, 'a countdown, not a date').toContainText(/in (59m|1h 0m)/);
  await rowActions(row).getByRole('button', { name: /Remove/ }).click();
  await expect.poll(async () => (await Visitor.visit(IP, '/ua-scope', BOT)).body, { timeout: 10_000 }).toContain('origin ok');
});

test('28. Right-click leads with the row\'s entity: a 1-hour Challenge on an unverified crawler reaches the proxy, and Filter by entity works', async ({ page }) => {
  await page.setViewportSize({ width: 1920, height: 1080 });
  const IP = '192.0.2.61';
  const BOT = { ...HTML, 'user-agent': 'Mozilla/5.0 (compatible; DuckDuckBot/1.1; +http://duckduckgo.com/duckduckbot.html)' };
  expect((await Visitor.visit(IP, '/entity-menu', BOT)).body, 'before the decision').toContain('origin ok');

  await openConsole(page);
  await nav(page, 'Events');
  await page.getByPlaceholder(/Search IP/).fill('entity-menu');
  const row = gridRow(page, 'events', '/entity-menu');
  await expect(row).toBeVisible({ timeout: 10_000 });
  await row.locator('[role="gridcell"]').first().click({ button: 'right' });

  const menu = page.getByRole('menu', { name: 'Row actions' });
  await expect(menu).toBeVisible();
  const box = (await menu.boundingBox())!;
  expect(box.y >= 8 && box.y + box.height <= 1080 - 8 && box.x + box.width <= 1920 - 8, `menu inside a 1080p screen (${JSON.stringify(box)})`).toBe(true);
  const targets = menu.locator('[data-testid^="ctx-target-"]');
  await expect(targets.first(), 'the entity comes first').toHaveAttribute('data-testid', 'ctx-target-entity');
  await expect(targets.first()).toContainText('DuckDuckBot (not verified)');
  // The User-Agent row is folded into the entity (same text); ASN and header FP need GeoIP and header fingerprints, off here.
  await expect(menu.getByTestId('ctx-target-ua')).toHaveCount(0);
  for (const id of ['ip', 'prefix', 'path']) {
    await expect(menu.getByTestId(`ctx-target-${id}`)).toBeVisible();
  }

  await menu.getByRole('radiogroup').getByText('1h', { exact: true }).click();
  await expect(menu.getByRole('menuitem', { name: 'Allow this crawler for 1 hour' }), 'anyone can send a User-Agent').toBeDisabled();
  await expect(menu.getByRole('menuitem', { name: 'Block this path for 1 hour' }), 'only a rule matches a path').toBeDisabled();
  await menu.getByRole('menuitem', { name: 'Challenge this crawler for 1 hour' }).click();

  await expect.poll(async () => (await Visitor.visit(IP, '/entity-menu', BOT)).body, { timeout: 10_000 }).toContain('/.well-known/aegis/verify');
  expect((await Visitor.visit(IP, '/entity-menu', HTML)).body, 'another User-Agent from the same address').toContain('origin ok');

  // The duration choice is remembered, and Filter by entity narrows Events to this crawler.
  await row.locator('[role="gridcell"]').first().click({ button: 'right' });
  await expect(menu.getByRole('radiogroup').getByRole('radio', { name: '1h' })).toBeChecked();
  await menu.getByRole('menuitem', { name: 'Filter by DuckDuckBot (not verified)' }).click();
  await expect(page.getByTestId('active-entity-filter')).toContainText('crawler:duckduckbot:unverified');

  await nav(page, 'Bans & blocks');
  const ban = gridRow(page, 'decisions', 'duckduckbot');
  await expect(ban).toContainText('Challenge');
  await rowActions(ban).getByRole('button', { name: /Remove/ }).click();
  await expect.poll(async () => (await Visitor.visit(IP, '/entity-menu', BOT)).body, { timeout: 10_000 }).toContain('origin ok');
});

test('29. A crawler that is not always allowed says it meets normal rules, and its Block link blocks it on the site\'s profile', async ({ page }) => {
  const IP = '192.0.2.62';
  const BOT = { ...HTML, 'user-agent': 'Mozilla/5.0 (compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)' };
  expect((await Visitor.visit(IP, '/crawler-block', BOT)).status, 'before the rule').toBe(200);

  await openConsole(page);
  await nav(page, 'Protection');
  await page.getByRole('tab', { name: /IP lists/ }).click();
  const row = page.getByTestId('crawler-perplexitybot');
  await expect(row.getByRole('switch', { name: 'PerplexityBot' })).not.toBeChecked();
  await expect(row).toContainText('Normal rules');
  await expect(page.getByText(/It is not blocked/), 'off is not the same as blocked').toBeVisible();
  await row.getByRole('button', { name: 'Block...' }).click();

  await expect(page.getByRole('textbox', { name: /Active profile/ }), 'the site\'s profile, not "default"').toHaveValue('mysite');
  const dialog = page.getByRole('dialog');
  await expect(dialog.getByTestId('rule-summary')).toContainText('the User-Agent contains "PerplexityBot"');
  await expect(dialog.getByTestId('rule-summary')).toContainText('Block (HTTP 403)');
  await dialog.getByRole('button', { name: 'Save rule' }).click();
  await saveAndApply(page);

  await expect.poll(async () => (await Visitor.visit(IP, '/crawler-block', BOT)).status, { timeout: 10_000 }).toBe(403);
  expect((await Visitor.visit(IP, '/crawler-block', HTML)).status, 'other User-Agents are unaffected').toBe(200);
});

test('30. By entity rolls a crawler\'s requests into one row (count, IPs, worst outcome) that expands and collapses, and allow-rule traffic can be hidden', async ({ page }) => {
  await page.setViewportSize({ width: 1920, height: 1080 });
  const BOT = { ...HTML, 'user-agent': 'Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)' };
  expect((await Visitor.visit('192.0.2.64', '/nest-a', BOT)).status).toBe(200);
  expect((await Visitor.visit('192.0.2.65', '/nest-b', BOT)).status).toBe(200);
  expect((await Visitor.visit('192.0.2.65', '/nest-c', BOT)).status).toBe(200);

  await openConsole(page);
  await nav(page, 'Events');
  const search = page.getByPlaceholder(/Search IP/);
  await search.fill('/nest-');
  await expect(gridRow(page, 'events', '/nest-c')).toBeVisible({ timeout: 10_000 });

  // Block one of its addresses for an hour from the menu, so the group holds a block.
  await gridRow(page, 'events', '/nest-b').locator('[role="gridcell"]').first().click({ button: 'right' });
  const menu = page.getByRole('menu', { name: 'Row actions' });
  await menu.getByRole('radiogroup').getByText('1h', { exact: true }).click();
  await menu.getByRole('menuitem', { name: 'Block this IP for 1 hour' }).click();
  await expect.poll(async () => (await Visitor.visit('192.0.2.65', '/nest-d', BOT)).status, { timeout: 10_000 }).toBe(403);
  await expect(gridRow(page, 'events', '/nest-d')).toBeVisible({ timeout: 10_000 });

  await page.getByRole('radiogroup', { name: 'Rows' }).getByText('By entity', { exact: true }).click();
  const parent = gridRows(page, 'events').filter({ has: page.getByTestId('entity-group') }).first();
  await expect(parent).toContainText('YandexBot (not verified)');
  await expect(parent).toContainText('4×');
  await expect(parent).toContainText('2 IPs');
  await expect(parent, 'the worst outcome in the group').toContainText('Block');
  await expect(gridRow(page, 'events', '/nest-a'), 'collapsed').toHaveCount(0);

  await parent.getByTestId('entity-group').click();
  await expect(gridRow(page, 'events', '/nest-a'), 'expanded').toBeVisible();
  await expect(gridRow(page, 'events', '/nest-b')).toBeVisible();
  await parent.getByTestId('entity-group').click();
  await expect(gridRow(page, 'events', '/nest-a'), 'collapsed again').toHaveCount(0);

  // Right-click on the rolled-up row acts on the whole entity.
  await parent.locator('[role="gridcell"]').first().click({ button: 'right' });
  await expect(menu.locator('[data-testid^="ctx-target-"]').first()).toContainText('YandexBot (not verified)');
  await page.keyboard.press('Escape');

  // A request an Allow rule let through (the ACME preset) hides with "Hide allow-rule traffic".
  expect((await Visitor.visit('192.0.2.67', '/.well-known/acme-challenge/nest-quiet', HTML)).status).toBe(200);
  await search.fill('nest-quiet');
  await expect(gridRow(page, 'events', 'nest-quiet')).toBeVisible({ timeout: 10_000 });
  await page.getByText('Hide allow-rule traffic', { exact: true }).click();
  await expect(gridRow(page, 'events', 'nest-quiet')).toHaveCount(0);
  await expect(page.getByText(/allow-rule hidden/)).toBeVisible();

  await nav(page, 'Bans & blocks');
  await rowActions(gridRow(page, 'decisions', '192.0.2.65')).getByRole('button', { name: /Remove/ }).click();
});

test('31. Personal agents (Poppy) on Bot signatures: the agent list refuses a bad address, and a forged session is scored once it is on', async ({ page }) => {
  const forged = () => Visitor.visit('192.0.2.97', '/poppy-forged', { ...HTML, 'poppy-session': 'forged.session.jwt' }).then((r) => r.body);
  expect(await forged(), 'off by default: the header is not looked at').toContain('origin ok');

  await openConsole(page);
  await nav(page, 'Protection');
  await page.getByRole('tab', { name: /Bot signatures/ }).click();
  const card = page.getByTestId('poppy-card');
  await card.getByTestId('poppy-enabled').locator('xpath=ancestor::*[contains(@class,"mantine-Switch-root")][1]').locator('.mantine-Switch-track').click();
  await expect(card.getByTestId('poppy-no-agents'), 'on with no agents says why nothing will verify').toBeVisible();
  const agent = card.getByRole('textbox', { name: 'Agent client_id' });
  await agent.fill('http://agent.example/client.json');
  await card.getByRole('button', { name: 'Add agent' }).click();
  await expect(card.getByText('The address must start with https://')).toBeVisible();
  await agent.fill('https://agent.example/client.json');
  await card.getByRole('button', { name: 'Add agent' }).click();
  await expect(card.getByText('https://agent.example/client.json')).toBeVisible();
  await expect(card.getByTestId('poppy-no-agents')).toHaveCount(0);
  await saveAndApply(page);

  await expect.poll(forged, { timeout: 10_000 }).not.toContain('origin ok');
  const cfg = await adminJSON<{ poppy?: { enabled: boolean; allowed_clients?: string[]; invalid_score: number } }>('/api/v1/config');
  expect(cfg.poppy).toMatchObject({ enabled: true, allowed_clients: ['https://agent.example/client.json'], invalid_score: 45 });
  await expect.poll(async () => (await eventFor('/poppy-forged'))?.tags ?? []).toContain('poppy:invalid');
  expect((await Visitor.visit('192.0.2.98', '/poppy-none', HTML)).body, 'no header: untouched').toContain('origin ok');
});

test('32. Overview shows challenged & blocked paths and drills into server-side Events ?path= history', async ({ page }) => {
  // Trigger several fresh stops on a distinctive path so it is guaranteed present in summary.top_paths.
  for (let i = 0; i < 5; i++) {
    const stopped = await Visitor.visit(DATACENTER, '/e2e-path-drill/item', HTML);
    expect(stopped.status).not.toBe(200);
  }

  await expect
    .poll(async () => {
      const s = await adminJSON<{ top_paths?: { path: string }[] }>('/api/v1/events/summary');
      return (s.top_paths ?? []).some((p) => p.path === '/e2e-path-drill/item');
    }, { timeout: 10_000 })
    .toBe(true);

  await openConsole(page);
  await nav(page, 'Overview');
  const row = page.getByTestId('top-path-row').filter({ hasText: '/e2e-path-drill/item' }).first();
  await expect(row).toBeVisible({ timeout: 10_000 });
  await row.click();

  await expect(page.getByTestId('active-path-filter')).toContainText('/e2e-path-drill/item');
  await expect(gridRow(page, 'events', '/e2e-path-drill/item')).toBeVisible({ timeout: 10_000 });

  // Typing a path directly into the search box also queries ?path= server-side in history mode.
  await page.getByRole('button', { name: 'Clear path filter' }).click();
  await page.getByPlaceholder(/Search IP/).fill('/secret-test');
  await expect(gridRow(page, 'events', '/secret-test')).toBeVisible({ timeout: 10_000 });
});
