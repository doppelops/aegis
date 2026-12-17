import { Button, Checkbox, Group, Popover, SimpleGrid, Stack, Text, useComputedColorScheme } from '@mantine/core';
import { IconColumns3, IconRestore } from '@tabler/icons-react';
import {
  AllCommunityModule,
  ColDef,
  ColumnState,
  GridApi,
  GridReadyEvent,
  ICellRendererParams,
  IRowNode,
  ModuleRegistry,
  colorSchemeDark,
  colorSchemeLight,
  themeQuartz,
} from 'ag-grid-community';
import { AgGridReact } from 'ag-grid-react';
import { ReactNode, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import './DataTable.css';

// One table for the whole Console, built on AG Grid Community (MIT, the accepted standard data grid for
// React). Every flat field of a row is a column; the operator picks which to show in the Columns
// picker, drags a header to move it, drags a column's edge to resize it (double-click auto-fits),
// clicks a header to sort, and opens a header's filter. Action columns (Ban, Rule, Remove) are pinned to
// the right so turning on more columns never hides them. The layout (visibility, order, widths, pinning,
// sort) is kept per table id in localStorage. By default the visible columns share the width they are
// given, so a table needs no sideways scroll; a column turned on takes a share of that width (the others
// narrow, down to a floor), and the table scrolls sideways only once the columns no longer fit or one is
// resized wider. A column just turned on is scrolled into view and flashed.

ModuleRegistry.registerModules([AllCommunityModule]);

export interface DataColumn<T> {
  id: string;
  /** Name shown in the header and in the column picker. */
  label: string;
  accessor: (row: T) => string | number | boolean | undefined;
  render: (row: T) => ReactNode;
  /** Shown until the operator changes it. Columns without this are only in the picker. */
  defaultVisible?: boolean;
  /** Relative starting width in pixels (visible columns share the real width in proportion). */
  width: number;
  align?: 'left' | 'right';
  /** An icon column (Ban, Rule, Remove, #): exact width, no sort, filter or resize, and not in the Columns picker. */
  fixed?: boolean;
  /** An action column: kept on the right edge outside the sideways scroll, and a click on it never opens the row. */
  pinRight?: boolean;
  /** Heading in the Columns picker that the column is listed under. */
  group?: string;
  /** Plain text for the browser tooltip when a cell is cut short. */
  title?: (row: T) => string | undefined;
}

/** Builds one column: an id, the header text, a value to sort and filter by, and how to draw the cell. */
export function dataCol<T>(
  id: string,
  label: string,
  accessor: DataColumn<T>['accessor'],
  render: DataColumn<T>['render'],
  meta: Omit<DataColumn<T>, 'id' | 'label' | 'accessor' | 'render'>,
): DataColumn<T> {
  return { id, label, accessor, render, ...meta };
}

const MIN_COL = 56;

// A module constant on purpose: a new object here on every render makes the grid re-apply the column
// definitions, which would undo what the operator picked in the Columns picker.
const DEFAULT_COL_DEF: ColDef = { filterParams: { buttons: ['reset'] } };
const STORE_VERSION = 2;

interface Stored {
  v: number;
  /** True while the visible columns still share the width given (nothing resized or widened by hand). */
  fit: boolean;
  state: ColumnState[];
}

function storageKey(id: string): string {
  return `aegis.grid.${id}`;
}

function readStored(id: string): Stored | null {
  try {
    const raw = window.localStorage.getItem(storageKey(id));
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Stored;
    return parsed && parsed.v === STORE_VERSION && Array.isArray(parsed.state) ? parsed : null;
  } catch {
    return null;
  }
}

function writeStored(id: string, value: Stored): void {
  try {
    window.localStorage.setItem(storageKey(id), JSON.stringify(value));
  } catch {
    // Private mode or a full quota: the layout just is not remembered.
  }
}

/** The narrowest a column gets while the visible columns share the width; past that the table scrolls sideways. */
function minWidth<T>(c: DataColumn<T>): number {
  return Math.max(MIN_COL, Math.round(c.width * 0.75));
}

/** The state of one column as it starts: its default visibility, and a proportional (flex) or exact width. */
function startState<T>(c: DataColumn<T>, fit: boolean, hide = !c.defaultVisible): ColumnState {
  const exact = c.fixed || !fit;
  return { colId: c.id, hide, pinned: c.pinRight ? 'right' : null, sort: null, flex: exact ? null : c.width, width: exact ? c.width : undefined };
}

interface Props<T> {
  /** Names this table's saved layout; keep it stable. */
  id: string;
  data: T[];
  columns: DataColumn<T>[];
  /** A stable key for a row; rows with the same key are made distinct. */
  getRowId?: (row: T) => string;
  onRowClick?: (row: T) => void;
  onRowContextMenu?: (row: T, event: MouseEvent) => void;
  initialSort?: { id: string; desc?: boolean }[];
  empty?: ReactNode;
  /** Shown to the left of the Columns button, above the table. */
  toolbar?: ReactNode;
  /** The order of the headings in the Columns picker (default: the order columns first mention them). */
  groupOrder?: string[];
  /** A fixed height (CSS) with the rows scrolling inside it; without it the table is as tall as its rows. */
  height?: string;
  /** Nested rows: a parent row's key, or a child row's parent key. Sorting moves a parent with its children under it. */
  rowGroup?: (row: T) => { key: string; child: boolean } | undefined;
}

/** Reorders sorted rows so each child follows its parent (children keep their sorted order). */
function keepChildrenUnderParents<T>(nodes: IRowNode<T>[], rowGroup: NonNullable<Props<T>['rowGroup']>): void {
  const kids = new Map<string, IRowNode<T>[]>();
  const tops: IRowNode<T>[] = [];
  for (const n of nodes) {
    const g = n.data ? rowGroup(n.data) : undefined;
    if (g?.child) kids.set(g.key, [...(kids.get(g.key) ?? []), n]);
    else tops.push(n);
  }
  const out = tops.flatMap((n) => {
    const g = n.data ? rowGroup(n.data) : undefined;
    const mine = g ? (kids.get(g.key) ?? []) : [];
    if (g) kids.delete(g.key);
    return [n, ...mine];
  });
  for (const orphans of kids.values()) out.push(...orphans);
  nodes.splice(0, nodes.length, ...out);
}

function valueType<T>(c: DataColumn<T>, sample: T | undefined): 'number' | 'boolean' | 'text' {
  const v = sample === undefined ? undefined : c.accessor(sample);
  return typeof v === 'number' ? 'number' : typeof v === 'boolean' ? 'boolean' : 'text';
}

export function DataTable<T>({ id, data, columns, getRowId, onRowClick, onRowContextMenu, initialSort, empty, toolbar, groupOrder, height, rowGroup }: Props<T>) {
  const scheme = useComputedColorScheme('dark', { getInitialValueInEffect: true });
  const theme = useMemo(
    () =>
      themeQuartz.withPart(scheme === 'dark' ? colorSchemeDark : colorSchemeLight).withParams({
        fontFamily: 'inherit',
        fontSize: 12,
        headerFontSize: 12,
        headerFontWeight: 700,
        backgroundColor: 'var(--mantine-color-body)',
        foregroundColor: 'var(--mantine-color-text)',
        borderColor: 'var(--mantine-color-default-border)',
        headerBackgroundColor: 'var(--mantine-color-body)',
        rowHoverColor: 'var(--mantine-color-default-hover)',
        accentColor: 'var(--mantine-primary-color-filled)',
        wrapperBorderRadius: 8,
        rowHeight: 36,
        headerHeight: 34,
        cellHorizontalPadding: 8,
      }),
    [scheme],
  );

  // The renderers read the latest columns, so a parent re-rendering with new closures never remounts cells.
  const colsRef = useRef(columns);
  colsRef.current = columns;
  const byId = useMemo(() => new Map(columns.map((c) => [c.id, c])), [columns]);

  const apiRef = useRef<GridApi<T> | null>(null);
  const fitRef = useRef(true);
  const storedRef = useRef<Stored | null>(null);
  if (storedRef.current === null) storedRef.current = readStored(id);
  const [visible, setVisible] = useState<Set<string>>(() => {
    const hidden = new Map((storedRef.current?.state ?? []).map((s) => [s.colId, Boolean(s.hide)]));
    return new Set(columns.filter((c) => !(hidden.has(c.id) ? hidden.get(c.id) : !c.defaultVisible)).map((c) => c.id));
  });

  // Rows are keyed by getRowId, with a counter added to a repeated key, so the grid always has distinct ids.
  const rowIds = useMemo(() => {
    const ids = new WeakMap<object, string>();
    const seen = new Map<string, number>();
    data.forEach((row, i) => {
      const base = getRowId ? getRowId(row) : String(i);
      const n = seen.get(base) ?? 0;
      seen.set(base, n + 1);
      ids.set(row as object, n === 0 ? base : `${base}#${n}`);
    });
    return ids;
  }, [data, getRowId]);

  const sample = data[0];
  const colKey = columns.map((c) => `${c.id}:${c.label}:${valueType(c, sample)}`).join('|');
  // Deliberately keyed by colKey: the grid's column definitions only change when the set of columns does.
  const colDefs = useMemo<ColDef<T>[]>(
    () =>
      colsRef.current.map((c) => {
        const kind = valueType(c, sample);
        const right = c.align === 'right';
        return {
          colId: c.id,
          headerName: c.label,
          valueGetter: (p) => (p.data ? c.accessor(p.data) : undefined),
          cellRenderer: (p: ICellRendererParams<T>) => {
            const cur = colsRef.current.find((x) => x.id === c.id);
            if (!p.data || !cur) return null;
            return (
              <div title={cur.title?.(p.data)} style={{ display: 'flex', alignItems: 'center', height: '100%', minWidth: 0 }}>
                <div style={{ minWidth: 0, maxWidth: '100%', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{cur.render(p.data)}</div>
              </div>
            );
          },
          initialHide: !c.defaultVisible,
          initialFlex: c.fixed ? undefined : c.width,
          initialWidth: c.fixed ? c.width : undefined,
          minWidth: c.fixed ? c.width : minWidth(c),
          maxWidth: c.fixed ? c.width : undefined,
          resizable: !c.fixed,
          sortable: !c.fixed,
          filter: c.fixed ? false : kind === 'number' ? 'agNumberColumnFilter' : 'agTextColumnFilter',
          filterValueGetter: kind === 'boolean' ? (p) => (p.data && c.accessor(p.data) ? 'yes' : 'no') : undefined,
          suppressHeaderFilterButton: c.fixed,
          initialPinned: c.pinRight ? 'right' : undefined,
          lockPinned: c.pinRight,
          suppressMovable: c.fixed,
          headerClass: right ? 'ag-right-aligned-header' : undefined,
          cellClass: right ? 'ag-right-aligned-cell' : undefined,
          initialSort: initialSort?.find((s) => s.id === c.id) ? (initialSort.find((s) => s.id === c.id)?.desc ? 'desc' : 'asc') : undefined,
        } satisfies ColDef<T>;
      }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [colKey],
  );

  // The top scrollbar copies the place and size of the grid's own sideways scrollbar (the middle columns,
  // not the pinned ones), and only shows when the columns are wider than the table.
  const wrapRef = useRef<HTMLDivElement>(null);
  const topRef = useRef<HTMLDivElement>(null);
  const [topBar, setTopBar] = useState({ show: false, left: 0, width: 0, content: 0 });
  const gridViewport = () => wrapRef.current?.querySelector<HTMLElement>('.ag-grid-viewport') ?? null;
  // Whichever bar the operator moves owns the sideways scroll until it has been still for a moment; the
  // other only follows. Without this each bar's (late) scroll event pulls the other back, and the
  // columns flick between two places.
  const scrollOwner = useRef<{ who: 'top' | 'grid' | null; timer: number }>({ who: null, timer: 0 });
  const claimScroll = (who: 'top' | 'grid') => {
    const o = scrollOwner.current;
    if (o.who && o.who !== who) return false;
    o.who = who;
    window.clearTimeout(o.timer);
    o.timer = window.setTimeout(() => (o.who = null), 150);
    return true;
  };
  const measureTopBar = useCallback(() => {
    // After the grid has laid the columns out.
    requestAnimationFrame(() => {
      const wrap = wrapRef.current;
      const vp = wrap?.querySelector<HTMLElement>('.ag-body-horizontal-scroll-viewport');
      if (!wrap || !vp) return;
      const next = {
        show: vp.scrollWidth > vp.clientWidth + 1,
        left: Math.round(vp.getBoundingClientRect().left - wrap.getBoundingClientRect().left),
        width: vp.clientWidth,
        content: vp.scrollWidth,
      };
      setTopBar((cur) => (cur.show === next.show && cur.left === next.left && cur.width === next.width && cur.content === next.content ? cur : next));
      if (topRef.current && !scrollOwner.current.who) topRef.current.scrollLeft = vp.scrollLeft;
    });
  }, []);

  // The bottom scrollbar narrows when the rows grow a vertical scrollbar; keep the top one the same size.
  useEffect(() => {
    const vp = wrapRef.current?.querySelector('.ag-body-horizontal-scroll-viewport');
    if (!vp) return;
    const ro = new ResizeObserver(measureTopBar);
    ro.observe(vp);
    return () => ro.disconnect();
  }, [measureTopBar, topBar.show]);

  /** Remembers the layout and updates the Columns picker; called after every change the grid reports. */
  const sync = useCallback(() => {
    const api = apiRef.current;
    if (!api) return;
    const state = api.getColumnState();
    setVisible(new Set(state.filter((s) => !s.hide).map((s) => s.colId)));
    writeStored(id, { v: STORE_VERSION, fit: fitRef.current, state });
  }, [id]);

  /** Turns the shared-width layout into exact widths (what is on screen now), once the operator sizes a column by hand. */
  const freezeWidths = useCallback(() => {
    const api = apiRef.current;
    if (!api || !fitRef.current) return;
    fitRef.current = false;
    api.applyColumnState({ state: api.getColumnState().filter((s) => !s.hide).map((s) => ({ colId: s.colId, flex: null, width: s.width })) });
  }, []);

  const onGridReady = useCallback(
    (e: GridReadyEvent<T>) => {
      apiRef.current = e.api;
      const stored = storedRef.current;
      if (stored) {
        // Saved layout, merged with the columns that exist now: new columns start as defaults, gone ones are dropped.
        const known = new Set(colsRef.current.map((c) => c.id));
        const kept = stored.state.filter((s) => known.has(s.colId));
        const have = new Set(kept.map((s) => s.colId));
        // A column added since goes where it is defined (after the column before it), not at the end.
        const merged = [...kept];
        colsRef.current.forEach((c, i) => {
          if (have.has(c.id)) return;
          const prev = colsRef.current.slice(0, i).reverse().find((p) => merged.some((s) => s.colId === p.id));
          merged.splice(prev ? merged.findIndex((s) => s.colId === prev.id) + 1 : 0, 0, startState(c, stored.fit));
        });
        fitRef.current = stored.fit;
        e.api.applyColumnState({ state: merged, applyOrder: true });
      }
      setVisible(new Set(e.api.getColumnState().filter((s) => !s.hide).map((s) => s.colId)));
    },
    [],
  );

  // Redraw the cells when the parent hands over new columns (new closures), without rebuilding the grid.
  useEffect(() => {
    apiRef.current?.refreshCells({ force: true });
  }, [columns]);

  /** How a column that is being turned on takes its width: a share of the table, or its own width once the operator has sized columns by hand. */
  const shownWidth = (c: DataColumn<T>): Partial<ColumnState> => (fitRef.current && !c.fixed ? { flex: c.width } : { flex: null, width: c.width });

  const setColumnVisible = (colId: string, show: boolean) => {
    const c = byId.get(colId);
    const api = apiRef.current;
    if (!c || !api) return;
    api.applyColumnState({ state: [{ colId, hide: !show, ...(show ? shownWidth(c) : {}) }] });
    if (show) {
      // A new column is added on the right; bring it into view and flash it, so turning it on visibly does something.
      api.ensureColumnVisible(colId);
      api.flashCells({ columns: [colId] });
    }
    sync();
  };

  const showAll = () => {
    apiRef.current?.applyColumnState({ state: columns.map((c) => ({ colId: c.id, hide: false, ...(visible.has(c.id) ? {} : shownWidth(c)) })) });
    sync();
  };

  /** Only the default columns, sharing the width (order, pins and sort are left as they are). */
  const defaults = () => {
    fitRef.current = true;
    apiRef.current?.applyColumnState({ state: columns.map((c) => ({ ...startState(c, true), sort: undefined })) });
    sync();
  };

  /** Everything back to how the table first looked: columns, order, widths, pinning and sort. */
  const reset = () => {
    fitRef.current = true;
    apiRef.current?.applyColumnState({
      state: columns.map((c) => ({ ...startState(c, true), sort: initialSort?.find((s) => s.id === c.id) ? (initialSort.find((s) => s.id === c.id)?.desc ? 'desc' : 'asc') : null })),
      applyOrder: true,
    });
    apiRef.current?.setFilterModel(null);
    sync();
  };

  const groups = useMemo(() => {
    const names: string[] = [];
    for (const c of columns) if (c.group && !names.includes(c.group)) names.push(c.group);
    const ordered = [...(groupOrder ?? []).filter((n) => names.includes(n)), ...names.filter((n) => !(groupOrder ?? []).includes(n))];
    const pickable = columns.filter((c) => !c.fixed);
    if (ordered.length === 0) return [{ name: '', items: pickable }];
    return ordered.map((name) => ({ name, items: pickable.filter((c) => c.group === name) })).concat(pickable.some((c) => !c.group) ? [{ name: 'Other', items: pickable.filter((c) => !c.group) }] : []);
  }, [columns, groupOrder]);
  const pickable = columns.filter((c) => !c.fixed);
  const shown = pickable.filter((c) => visible.has(c.id)).length;
  const wide = groups.length > 1;

  const gridStyle = height ? { height } : undefined;

  return (
    <Stack gap="xs">
      <Group justify="space-between" align="center" gap="xs" wrap="wrap">
        <div className="aegis-table-toolbar">{toolbar}</div>
        <Popover width={wide ? Math.min(660, 190 * groups.length) : 380} position="bottom-end" withArrow shadow="md" keepMounted={false}>
          <Popover.Target>
            <Button size="compact-xs" variant="light" leftSection={<IconColumns3 size={14} />}>
              Columns ({shown}/{pickable.length})
            </Button>
          </Popover.Target>
          <Popover.Dropdown>
            <Stack gap="xs">
              <Group justify="space-between" gap="xs" wrap="nowrap">
                <Text size="xs" fw={700}>
                  Show columns
                </Text>
                <Group gap={2} wrap="nowrap">
                  <Button size="compact-xs" variant="subtle" onClick={showAll}>
                    Show all
                  </Button>
                  <Button size="compact-xs" variant="subtle" onClick={defaults}>
                    Defaults
                  </Button>
                  <Button size="compact-xs" variant="subtle" leftSection={<IconRestore size={12} />} onClick={reset}>
                    Reset layout
                  </Button>
                </Group>
              </Group>
              <SimpleGrid cols={wide ? groups.length : pickable.length > 8 ? 2 : 1} spacing="md" verticalSpacing="xs">
                {groups.map((g) => (
                  <Stack key={g.name || 'all'} gap={4} align="flex-start">
                    {g.name && (
                      <Text size="xs" fw={700} c="dimmed" tt="uppercase">
                        {g.name}
                      </Text>
                    )}
                    {g.items.map((c) => (
                      <Checkbox
                        key={c.id}
                        size="xs"
                        label={c.label}
                        checked={visible.has(c.id)}
                        onChange={(e) => setColumnVisible(c.id, e.currentTarget.checked)}
                      />
                    ))}
                  </Stack>
                ))}
              </SimpleGrid>
            </Stack>
          </Popover.Dropdown>
        </Popover>
      </Group>

      <div data-testid={`table-${id}`} className="aegis-grid" ref={wrapRef}>
        {/* A second sideways scrollbar above the header, moving with the grid's own one at the bottom. */}
        <div
          ref={topRef}
          className="aegis-grid-topscroll"
          aria-hidden
          onScroll={(e) => {
            // Scroll the grid's own viewport: AG Grid moves its bottom scrollbar from it (a scroll set on the
            // bottom scrollbar itself is ignored while the viewport is in control).
            if (!claimScroll('top')) return;
            const gv = gridViewport();
            if (gv && Math.abs(gv.scrollLeft - e.currentTarget.scrollLeft) > 1) gv.scrollLeft = e.currentTarget.scrollLeft;
          }}
          style={{ display: topBar.show ? 'block' : 'none', marginLeft: topBar.left, width: topBar.width }}
        >
          <div style={{ width: topBar.content, height: 1 }} />
        </div>
        <div
          style={gridStyle}
          onContextMenu={
            onRowContextMenu
              ? (e) => {
                  if ((e.target as HTMLElement | null)?.closest('.ag-row')) e.preventDefault();
                }
              : undefined
          }
        >
        <AgGridReact<T>
          theme={theme}
          rowData={data}
          columnDefs={colDefs}
          domLayout={height ? 'normal' : 'autoHeight'}
          getRowId={(p) => rowIds.get(p.data as object) ?? String(p.data)}
          onGridReady={onGridReady}
          onColumnMoved={(e) => e.finished && sync()}
          onColumnVisible={sync}
          onColumnPinned={sync}
          onSortChanged={sync}
          postSortRows={rowGroup ? (p) => keepChildrenUnderParents(p.nodes, rowGroup) : undefined}
          onColumnResized={(e) => {
            if (!e.finished || !e.column) return;
            // A hand-made resize (or double-click auto-fit) turns the shared-width layout into exact widths.
            if (e.source === 'uiColumnResized' || e.source === 'autosizeColumns') freezeWidths();
            if (e.source !== 'flex') sync();
            measureTopBar();
          }}
          onCellClicked={(e) => {
            const c = e.colDef.colId ? byId.get(e.colDef.colId) : undefined;
            if (onRowClick && e.data && !c?.pinRight) onRowClick(e.data);
          }}
          preventDefaultOnContextMenu={Boolean(onRowContextMenu)}
          onCellContextMenu={(e) => {
            if (!onRowContextMenu || !e.data || !e.event) return;
            const me = e.event as MouseEvent;
            if (typeof me.clientX !== 'number') return;
            me.preventDefault();
            onRowContextMenu(e.data, me);
          }}
          onBodyScroll={(e) => {
            if (e.direction !== 'horizontal' || !claimScroll('grid')) return;
            if (topRef.current && Math.abs(topRef.current.scrollLeft - e.left) > 1) topRef.current.scrollLeft = e.left;
          }}
          onDisplayedColumnsChanged={measureTopBar}
          onGridSizeChanged={measureTopBar}
          onFirstDataRendered={measureTopBar}
          maintainColumnOrder
          suppressDragLeaveHidesColumns
          suppressColumnVirtualisation
          suppressCellFocus
          animateRows={false}
          tooltipShowDelay={500}
          noRowsOverlayComponent={() => <>{empty ?? <Text size="sm" c="dimmed">Nothing to show.</Text>}</>}
          rowStyle={onRowClick ? { cursor: 'pointer' } : undefined}
          defaultColDef={DEFAULT_COL_DEF}
        />
        </div>
      </div>
    </Stack>
  );
}
