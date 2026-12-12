import { Button, Checkbox, Group, Popover, ScrollArea, Stack, Text } from '@mantine/core';
import { IconArrowDown, IconArrowUp, IconColumns3, IconRestore } from '@tabler/icons-react';
import {
  ColumnDef,
  ColumnOrderState,
  ColumnSizingState,
  SortingState,
  VisibilityState,
  flexRender,
  getCoreRowModel,
  getSortedRowModel,
  useReactTable,
} from '@tanstack/react-table';
import { ReactNode, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';

// One table for the whole Console, built on TanStack Table v8 (the accepted standard for headless React
// tables). Every flat field of a row is a column; the operator picks which to show, drags a header to
// move it, drags a column's right edge to resize it, and clicks a header to sort. Those choices are kept
// per table id in localStorage. By default the visible columns share the width they are given, so a
// table needs no sideways scroll; scrolling only appears if the operator turns on more columns than fit
// or resizes columns wider than the page.

declare module '@tanstack/react-table' {
  interface ColumnMeta<TData, TValue> {
    /** Name shown in the header and in the column picker. */
    label: string;
    /** Shown until the operator changes it. Columns without this are only in the picker. */
    defaultVisible?: boolean;
    /** Relative starting width in pixels (columns share the real width in proportion). */
    width?: number;
    align?: 'left' | 'right';
    /** Keeps exactly this width when the table is fitted to the page (small icon columns). */
    fixed?: boolean;
    /** Plain text for the browser tooltip when a cell is cut short. */
    title?: (row: TData) => string | undefined;
  }
}

/** Builds one column: an id, the header text, a value to sort and search by, and how to draw the cell. */
export function dataCol<T>(
  id: string,
  label: string,
  accessor: (row: T) => string | number | boolean | undefined,
  render: (row: T) => ReactNode,
  meta: { defaultVisible?: boolean; width: number; align?: 'left' | 'right'; fixed?: boolean; title?: (row: T) => string | undefined },
): ColumnDef<T, unknown> {
  return { id, accessorFn: accessor, header: label, cell: (c) => render(c.row.original), meta: { label, ...meta } } as ColumnDef<T, unknown>;
}

const MIN_COL = 56;

/** Shares `total` pixels between columns in proportion to their starting widths; fixed columns and the floor keep their size. */
function fitWidths(starts: number[], fixed: boolean[], total: number): number[] {
  const out = starts.map((w, i) => (fixed[i] ? w : 0));
  let free = starts.map((_, i) => i).filter((i) => !fixed[i]);
  let room = total - out.reduce((a, b) => a + b, 0);
  for (;;) {
    const sum = free.reduce((a, i) => a + starts[i], 0);
    const scale = sum > 0 ? Math.max(room, 0) / sum : 0;
    const tooSmall = free.filter((i) => starts[i] * scale < MIN_COL);
    if (tooSmall.length === 0) {
      for (const i of free) out[i] = Math.floor(starts[i] * scale);
      return out;
    }
    for (const i of tooSmall) {
      out[i] = MIN_COL;
      room -= MIN_COL;
    }
    free = free.filter((i) => !tooSmall.includes(i));
    if (free.length === 0) return out;
  }
}
const STORE_VERSION = 1;

interface Stored {
  v: number;
  visibility: VisibilityState;
  order: ColumnOrderState;
  sizing: ColumnSizingState;
}

function storageKey(id: string): string {
  return `aegis.table.${id}`;
}

function readStored(id: string): Partial<Stored> {
  try {
    const raw = window.localStorage.getItem(storageKey(id));
    if (!raw) return {};
    const parsed = JSON.parse(raw) as Stored;
    return parsed && parsed.v === STORE_VERSION ? parsed : {};
  } catch {
    return {};
  }
}

interface Props<T> {
  /** Names this table's saved layout; keep it stable. */
  id: string;
  data: T[];
  columns: ColumnDef<T, unknown>[];
  getRowId?: (row: T, index: number) => string;
  onRowClick?: (row: T) => void;
  initialSort?: SortingState;
  empty?: ReactNode;
  /** Shown to the left of the Columns button, above the table. */
  toolbar?: ReactNode;
}

function colId<T>(c: ColumnDef<T, unknown>): string {
  return (c.id ?? (c as { accessorKey?: string }).accessorKey) as string;
}

export function DataTable<T>({ id, data, columns, getRowId, onRowClick, initialSort, empty, toolbar }: Props<T>) {
  const ids = useMemo(() => columns.map((c) => colId(c)), [columns]);
  const defaults = useMemo(() => {
    const v: VisibilityState = {};
    for (const c of columns) v[colId(c)] = Boolean(c.meta?.defaultVisible);
    return v;
  }, [columns]);

  const [stored] = useState(() => readStored(id));
  const [visibility, setVisibility] = useState<VisibilityState>(() => ({ ...defaults, ...(stored.visibility ?? {}) }));
  const [order, setOrder] = useState<ColumnOrderState>(() => {
    const known = (stored.order ?? []).filter((c) => ids.includes(c));
    return [...known, ...ids.filter((c) => !known.includes(c))];
  });
  const [sizing, setSizing] = useState<ColumnSizingState>(() => stored.sizing ?? {});
  const [sorting, setSorting] = useState<SortingState>(initialSort ?? []);
  const [dragId, setDragId] = useState<string | null>(null);

  useEffect(() => {
    try {
      window.localStorage.setItem(storageKey(id), JSON.stringify({ v: STORE_VERSION, visibility, order, sizing } satisfies Stored));
    } catch {
      // Private mode or a full quota: the layout just is not remembered.
    }
  }, [id, visibility, order, sizing]);

  const table = useReactTable({
    data,
    columns,
    getRowId,
    state: { sorting, columnVisibility: visibility, columnOrder: order, columnSizing: sizing },
    onSortingChange: setSorting,
    onColumnVisibilityChange: setVisibility,
    onColumnOrderChange: setOrder,
    onColumnSizingChange: setSizing,
    enableColumnResizing: true,
    columnResizeMode: 'onChange',
    defaultColumn: { minSize: MIN_COL, size: 120 },
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
  });

  // Fit the visible columns into the width the page gives the table.
  const wrapRef = useRef<HTMLDivElement>(null);
  const [wrapWidth, setWrapWidth] = useState(0);
  useLayoutEffect(() => {
    const el = wrapRef.current;
    if (!el) return;
    setWrapWidth(el.clientWidth);
    const ro = new ResizeObserver(() => setWrapWidth(el.clientWidth));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const leaf = table.getVisibleLeafColumns();
  const customSized = Object.keys(sizing).length > 0;
  const startWidth = (c: (typeof leaf)[number]) => sizing[c.id] ?? c.columnDef.meta?.width ?? c.getSize();
  const starts = leaf.map(startWidth);
  const widths =
    !customSized && wrapWidth > 0
      ? fitWidths(starts, leaf.map((c) => Boolean(c.columnDef.meta?.fixed)), wrapWidth)
      : starts.map((w) => Math.max(MIN_COL, w));
  const total = widths.reduce((a, b) => a + b, 0);
  const tableWidth = customSized ? Math.max(total, wrapWidth) : Math.max(total, wrapWidth > 0 ? wrapWidth : total);

  const startResize = useCallback(
    (e: React.MouseEvent, colIdx: number) => {
      e.preventDefault();
      e.stopPropagation();
      const startX = e.clientX;
      const base: ColumnSizingState = {};
      leaf.forEach((c, i) => {
        base[c.id] = widths[i];
      });
      const target = leaf[colIdx].id;
      const move = (ev: MouseEvent) => {
        setSizing({ ...base, [target]: Math.max(MIN_COL, base[target] + ev.clientX - startX) });
      };
      const up = () => {
        window.removeEventListener('mousemove', move);
        window.removeEventListener('mouseup', up);
      };
      window.addEventListener('mousemove', move);
      window.addEventListener('mouseup', up);
    },
    // leaf and widths change every render; the handler only needs this render's values.
    [leaf, widths.join(',')],
  );

  const moveColumn = (from: string, to: string) => {
    if (from === to) return;
    const next = order.filter((c) => c !== from);
    next.splice(next.indexOf(to), 0, from);
    setOrder(next);
  };

  const reset = () => {
    setVisibility(defaults);
    setOrder(ids);
    setSizing({});
    setSorting(initialSort ?? []);
  };

  const rows = table.getRowModel().rows;

  return (
    <Stack gap="xs">
      <Group justify="space-between" gap="xs" wrap="wrap">
        <div>{toolbar}</div>
        <Popover width={260} position="bottom-end" withArrow shadow="md">
          <Popover.Target>
            <Button size="compact-xs" variant="light" leftSection={<IconColumns3 size={14} />} aria-label="Columns">
              Columns
            </Button>
          </Popover.Target>
          <Popover.Dropdown>
            <Stack gap={6}>
              <Group justify="space-between">
                <Text size="xs" fw={700}>
                  Show columns
                </Text>
                <Button size="compact-xs" variant="subtle" leftSection={<IconRestore size={12} />} onClick={reset}>
                  Reset columns
                </Button>
              </Group>
              <ScrollArea.Autosize mah={320} offsetScrollbars>
                <Stack gap={4}>
                  {order.map((cid) => {
                    const col = table.getColumn(cid);
                    if (!col) return null;
                    return (
                      <Checkbox
                        key={cid}
                        size="xs"
                        label={col.columnDef.meta?.label ?? cid}
                        checked={col.getIsVisible()}
                        onChange={(e) => col.toggleVisibility(e.currentTarget.checked)}
                      />
                    );
                  })}
                </Stack>
              </ScrollArea.Autosize>
            </Stack>
          </Popover.Dropdown>
        </Popover>
      </Group>

      <div ref={wrapRef} data-testid={`table-${id}`} style={{ overflowX: 'auto', width: '100%' }}>
        <table
          style={{ tableLayout: 'fixed', width: tableWidth, borderCollapse: 'collapse', fontSize: 'var(--mantine-font-size-xs)' }}
          className="aegis-data-table"
        >
          <colgroup>
            {leaf.map((c, i) => (
              <col key={c.id} style={{ width: widths[i] }} />
            ))}
          </colgroup>
          <thead>
            <tr>
              {table.getHeaderGroups()[0]?.headers.map((h, i) => {
                const meta = h.column.columnDef.meta;
                const sorted = h.column.getIsSorted();
                return (
                  <th
                    key={h.id}
                    draggable
                    onDragStart={() => setDragId(h.column.id)}
                    onDragOver={(e) => dragId && e.preventDefault()}
                    onDrop={() => {
                      if (dragId) moveColumn(dragId, h.column.id);
                      setDragId(null);
                    }}
                    onDragEnd={() => setDragId(null)}
                    onClick={h.column.getToggleSortingHandler()}
                    title={`${meta?.label ?? h.id}: click to sort, drag to move`}
                    style={{
                      position: 'relative',
                      textAlign: meta?.align ?? 'left',
                      padding: '6px 8px',
                      cursor: 'pointer',
                      userSelect: 'none',
                      whiteSpace: 'nowrap',
                      overflow: 'hidden',
                      textOverflow: 'ellipsis',
                      borderBottom: '1px solid var(--mantine-color-default-border)',
                      opacity: dragId === h.column.id ? 0.5 : 1,
                    }}
                  >
                    <span style={{ fontWeight: 700 }}>{meta?.label ?? h.id}</span>
                    {sorted === 'asc' && <IconArrowUp size={12} style={{ verticalAlign: 'middle', marginLeft: 2 }} />}
                    {sorted === 'desc' && <IconArrowDown size={12} style={{ verticalAlign: 'middle', marginLeft: 2 }} />}
                    <div
                      role="separator"
                      aria-label={`Resize ${meta?.label ?? h.id}`}
                      draggable={false}
                      onClick={(e) => e.stopPropagation()}
                      onMouseDown={(e) => startResize(e, i)}
                      style={{ position: 'absolute', top: 0, right: 0, width: 6, height: '100%', cursor: 'col-resize' }}
                    />
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr
                key={row.id}
                onClick={onRowClick ? () => onRowClick(row.original) : undefined}
                className="aegis-data-row"
                style={{ cursor: onRowClick ? 'pointer' : undefined, borderBottom: '1px solid var(--mantine-color-default-border)' }}
              >
                {row.getVisibleCells().map((cell) => {
                  const meta = cell.column.columnDef.meta;
                  return (
                    <td
                      key={cell.id}
                      title={meta?.title?.(row.original)}
                      style={{
                        padding: '5px 8px',
                        textAlign: meta?.align ?? 'left',
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                        whiteSpace: 'nowrap',
                      }}
                    >
                      {flexRender(cell.column.columnDef.cell, cell.getContext())}
                    </td>
                  );
                })}
              </tr>
            ))}
            {rows.length === 0 && (
              <tr>
                <td colSpan={Math.max(leaf.length, 1)} style={{ padding: 12 }}>
                  {empty ?? <Text size="sm" c="dimmed">Nothing to show.</Text>}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </Stack>
  );
}
