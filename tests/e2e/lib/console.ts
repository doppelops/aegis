import { expect, Locator, Page } from '@playwright/test';
import { consoleUrl } from './env';

export async function openConsole(page: Page): Promise<void> {
  await page.goto(consoleUrl());
  await expect(page.getByRole('heading', { name: 'Aegis Console' })).toBeVisible();
}

/** Click a left-hand menu item ("Domains & routes" names the group, so take the last match). */
export async function nav(page: Page, name: string): Promise<void> {
  await page.getByRole('navigation').getByText(name, { exact: true }).last().click();
}

/** Press Save & Apply and wait for the console's answer, so the next live request sees the new config. */
export async function saveAndApply(page: Page): Promise<void> {
  const saved = page.waitForResponse((r) => r.url().includes('/api/v1/config') && r.request().method() === 'PUT');
  await page.getByRole('button', { name: 'Save & Apply' }).click();
  const res = await saved;
  expect(res.status(), `Save & Apply answered ${res.status()}: ${await res.text()}`).toBeLessThan(300);
}

/**
 * Collects what a person would notice going wrong in the Console: uncaught page errors, console errors
 * and failed /api/v1 calls. Returned list must be empty at the end of a test.
 */
export function watchForErrors(page: Page): string[] {
  const problems: string[] = [];
  page.on('pageerror', (e) => problems.push(`page error: ${e.message}`));
  page.on('console', (m) => {
    if (m.type() === 'error') problems.push(`console error: ${m.text()}`);
  });
  page.on('response', (r) => {
    if (r.url().includes('/api/v1/') && r.status() >= 400) problems.push(`${r.request().method()} ${new URL(r.url()).pathname} -> ${r.status()}`);
  });
  return problems;
}

/** The first whole number written before `label` in the text of the element holding `anchor` (a Console stat card). */
export async function statBefore(page: Page, anchor: string, label: string): Promise<number> {
  const card = page.getByText(anchor, { exact: false }).first().locator('xpath=ancestor::*[contains(@class,"aegis-stat-cell") or contains(@class,"aegis-section") or contains(@class,"mantine-Card-root") or contains(@class,"mantine-Paper-root")][1]');
  const text = (await card.innerText()).replace(/\s+/g, ' ');
  const m = new RegExp(`(\\d[\\d,]*)\\s+${label}`).exec(text);
  if (!m) throw new Error(`no "<number> ${label}" in the "${anchor}" card: ${text}`);
  return Number(m[1].replace(/,/g, ''));
}

// The Console tables are AG Grid. A data row is one `.ag-row` element holding the ordinary cells and, at the
// right edge, the pinned action cells (Ban, Rule, Remove) in `.ag-grid-pinned-right-cells`.

/** Every data row of a Console table ("events", "routes", "decisions", ...) that is drawn right now. */
export const gridRows = (page: Page, table = 'events'): Locator => page.getByTestId(`table-${table}`).locator('.ag-row');

/** The first row of a table whose cells contain `text`. */
export const gridRow = (page: Page, table: string, text: string): Locator => gridRows(page, table).filter({ hasText: text }).first();

/** The pinned right-hand cells (Ban, Rule, ...) of a row. */
export const rowActions = (row: Locator): Locator => row.locator('.ag-grid-pinned-right-cells');

/** The ids of the columns pinned to the right edge, read from the first row. */
export async function pinnedRight(page: Page, table = 'events'): Promise<string[]> {
  const cells = rowActions(gridRows(page, table).first()).locator('[role="gridcell"]');
  return (await cells.evaluateAll((els) => els.map((e) => e.getAttribute('col-id') ?? ''))).sort();
}

/** Open the Columns picker of a table (the button shows "Columns (shown/total)"). */
export async function openColumns(page: Page): Promise<Locator> {
  await page.getByRole('button', { name: /^Columns \(/ }).click();
  const picker = page.locator('.mantine-Popover-dropdown', { hasText: 'Show columns' });
  await expect(picker).toBeVisible();
  return picker;
}
