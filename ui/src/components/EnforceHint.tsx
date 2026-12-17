import { useEffect, useState } from 'react';
import { Alert, Button, Code, Group, Loader, Stack, Text } from '@mantine/core';
import { IconListSearch } from '@tabler/icons-react';
import { api } from '../api/client';

/** How many recent events the check reads; more shows as "200+". */
const BLAST_LIMIT = 200;
/** How many example paths the hint names. */
const EXAMPLE_PATHS = 3;

/** What switching an add-on from Watch to Enforce would have touched in the last 24 hours. */
export interface BlastRadius {
  count: number;
  /** The check stopped at BLAST_LIMIT events, so there were at least that many. */
  capped: boolean;
  /** Request paths seen, most frequent first; empty when events.record_requests is off. */
  paths: string[];
}

export type BlastState = { loading: true } | { loading: false; data?: BlastRadius; error?: string };

async function fetchBlastRadius(tag: string, signal: AbortSignal): Promise<BlastRadius> {
  const since = new Date(Date.now() - 24 * 3600_000).toISOString();
  const { events } = await api.queryEvents({ tag, since, limit: BLAST_LIMIT }, signal);
  const byPath = new Map<string, number>();
  for (const ev of events) {
    if (ev.path) byPath.set(ev.path, (byPath.get(ev.path) ?? 0) + 1);
  }
  const paths = [...byPath.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([p]) => p);
  return { count: events.length, capped: events.length >= BLAST_LIMIT, paths };
}

/** Reads the last 24 hours of events tagged `tag` while `active` is true (Watch → Enforce pending). */
export function useBlastRadius(tag: string | undefined, active: boolean): BlastState | null {
  const [state, setState] = useState<BlastState | null>(null);
  useEffect(() => {
    if (!active || !tag) {
      setState(null);
      return;
    }
    const ctl = new AbortController();
    setState({ loading: true });
    fetchBlastRadius(tag, ctl.signal).then(
      (data) => {
        if (!ctl.signal.aborted) setState({ loading: false, data });
      },
      (err: unknown) => {
        if (!ctl.signal.aborted) setState({ loading: false, error: err instanceof Error ? err.message : String(err) });
      },
    );
    return () => ctl.abort();
  }, [tag, active]);
  return state;
}

function summary(d: BlastRadius): string {
  if (d.count === 0) return 'No matching requests in the last 24 hours.';
  const n = d.capped ? `${BLAST_LIMIT}+` : String(d.count);
  const across = d.paths.length > 0 ? ` across ${d.paths.length}${d.capped ? '+' : ''} path${d.paths.length === 1 ? '' : 's'}` : '';
  return `Enforcing would have matched ${n} request${d.count === 1 ? '' : 's'}${across} in the last 24 hours.`;
}

/**
 * The Watch → Enforce check: how many recent requests the add-on tagged (and on which pages), so the
 * operator sees what enforcing would touch before it does. Confirm and Cancel show only when given.
 */
export function EnforceHint({
  state,
  onReview,
  onConfirm,
  onCancel,
  busy = false,
}: {
  state: BlastState;
  onReview?: () => void;
  onConfirm?: () => void;
  onCancel?: () => void;
  busy?: boolean;
}) {
  const d = !state.loading ? state.data : undefined;
  const hits = (d?.count ?? 0) > 0;
  const color = state.loading ? 'gray' : state.error ? 'red' : hits ? 'yellow' : 'teal';
  return (
    <Alert color={color} variant="light" p="xs" data-testid="enforce-hint">
      <Stack gap={6}>
        {state.loading && (
          <Group gap="xs">
            <Loader size="xs" />
            <Text size="xs">Checking the last 24 hours of events…</Text>
          </Group>
        )}
        {!state.loading && state.error && <Text size="xs">Could not check recent events ({state.error}). You can still enforce.</Text>}
        {d && (
          <>
            <Text size="xs" fw={500}>
              {summary(d)}
            </Text>
            {d.paths.length > 0 && (
              <Text size="xs">
                For example:{' '}
                {d.paths.slice(0, EXAMPLE_PATHS).map((p, i) => (
                  <span key={p}>
                    {i > 0 && ', '}
                    <Code>{p}</Code>
                  </span>
                ))}
              </Text>
            )}
            {hits && d.paths.length === 0 && (
              <Text size="xs" c="dimmed">
                Pages are not recorded. To see which pages, turn on Integrations → Event history → Request details.
              </Text>
            )}
          </>
        )}
        {(onConfirm || onCancel || (hits && onReview)) && (
          <Group gap="xs">
            {hits && onReview && (
              <Button size="compact-xs" variant="light" leftSection={<IconListSearch size={12} />} onClick={onReview}>
                Review events
              </Button>
            )}
            {onConfirm && (
              <Button size="compact-xs" color={hits ? 'yellow' : undefined} onClick={onConfirm} loading={busy} disabled={state.loading}>
                Confirm Enforce
              </Button>
            )}
            {onCancel && (
              <Button size="compact-xs" variant="default" onClick={onCancel} disabled={busy}>
                Cancel
              </Button>
            )}
          </Group>
        )}
      </Stack>
    </Alert>
  );
}
