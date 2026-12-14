import { useMemo } from 'react';
import { Alert, Badge, Group, Loader, Stack, Text, useComputedColorScheme } from '@mantine/core';
import type { ECElementEvent, EChartsCoreOption } from 'echarts/core';
import { EventCount } from '../api/client';
import {
  EventHistoryConfig,
  effectiveAllowedSamplePercent,
  historyBackendLabel,
  isDatabaseHistoryBackend,
  isPersistentHistoryBackend,
} from '../api/configTypes';
import { EChart } from './EChart';
import { EmptyState, SectionCard } from './ui';

interface Props {
  counts: EventCount[];
  since: string;
  until: string;
  loading?: boolean;
  error?: string | null;
  historyConfig?: EventHistoryConfig;
  onSelectBucket?: (startIso: string, endIso: string) => void;
  onOpenHistorySettings?: () => void;
}

interface Bucket {
  startMs: number;
  endMs: number;
  allowed: number;
  challenged: number;
  denied: number;
  other: number;
  total: number;
}

const MINUTE_MS = 60_000;
const BUCKET_STEPS_MS = [
  1 * MINUTE_MS,
  2 * MINUTE_MS,
  5 * MINUTE_MS,
  10 * MINUTE_MS,
  15 * MINUTE_MS,
  30 * MINUTE_MS,
  60 * MINUTE_MS,
  120 * MINUTE_MS,
  180 * MINUTE_MS,
  360 * MINUTE_MS,
  720 * MINUTE_MS,
  1440 * MINUTE_MS,
];

function chooseBucketMs(spanMs: number): number {
  const maxBars = 60;
  for (const step of BUCKET_STEPS_MS) {
    if (Math.ceil(spanMs / step) <= maxBars) {
      return step;
    }
  }
  return BUCKET_STEPS_MS[BUCKET_STEPS_MS.length - 1];
}

function formatAxisLabel(ms: number, multiDay: boolean): string {
  const d = new Date(ms);
  if (multiDay) {
    return d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false });
  }
  return d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', hour12: false });
}

function formatBucketStep(ms: number): string {
  const mins = Math.round(ms / MINUTE_MS);
  if (mins < 60) return `${mins}m`;
  const hours = mins / 60;
  if (hours < 24) return `${hours}h`;
  return `${hours / 24}d`;
}

export function EventCountsChart({
  counts,
  since,
  until,
  loading,
  error,
  historyConfig,
  onSelectBucket,
  onOpenHistorySettings,
}: Props) {
  const scheme = useComputedColorScheme('dark', { getInitialValueInEffect: true });
  const isDark = scheme === 'dark';

  const { buckets, bucketMs, totals, multiDay } = useMemo(() => {
    const rawUntil = Date.parse(until);
    const rawSince = Date.parse(since);
    const untilMs = Number.isFinite(rawUntil) ? rawUntil : Date.now();
    const sinceMs = Number.isFinite(rawSince) && rawSince < untilMs ? rawSince : untilMs - 60 * MINUTE_MS;
    const spanMs = Math.max(untilMs - sinceMs, MINUTE_MS);
    const step = chooseBucketMs(spanMs);

    const alignedStart = Math.floor(sinceMs / step) * step;
    const alignedEnd = Math.max(alignedStart + step, Math.ceil(untilMs / step) * step);
    const count = Math.min(Math.max(Math.ceil((alignedEnd - alignedStart) / step), 1), 72);

    const list: Bucket[] = Array.from({ length: count }, (_, i) => ({
      startMs: alignedStart + i * step,
      endMs: alignedStart + (i + 1) * step,
      allowed: 0,
      challenged: 0,
      denied: 0,
      other: 0,
      total: 0,
    }));

    const agg = { allowed: 0, challenged: 0, denied: 0, other: 0, total: 0 };

    for (const c of counts) {
      const ts = Date.parse(c.minute);
      if (!Number.isFinite(ts) || c.count <= 0) continue;
      const idx = Math.floor((ts - alignedStart) / step);
      if (idx < 0 || idx >= list.length) continue;
      const b = list[idx];
      if (c.kind === 'request.allowed' || c.kind === 'challenge.solved') {
        b.allowed += c.count;
        agg.allowed += c.count;
      } else if (c.kind === 'challenge.issued') {
        b.challenged += c.count;
        agg.challenged += c.count;
      } else if (c.kind === 'request.denied' || c.kind === 'challenge.failed' || c.kind === 'firewall.drop') {
        b.denied += c.count;
        agg.denied += c.count;
      } else {
        b.other += c.count;
        agg.other += c.count;
      }
      b.total += c.count;
      agg.total += c.count;
    }

    return { buckets: list, bucketMs: step, totals: agg, multiDay: spanMs > 24 * 60 * MINUTE_MS };
  }, [counts, since, until]);

  const option = useMemo<EChartsCoreOption>(() => {
    const textColor = isDark ? '#909296' : '#5c5f66';
    const splitLine = isDark ? 'rgba(255,255,255,0.08)' : 'rgba(0,0,0,0.07)';
    const tooltipBg = isDark ? '#1f2128' : '#ffffff';
    const tooltipBorder = isDark ? '#373a40' : '#dee2e6';
    const tooltipText = isDark ? '#f1f3f5' : '#1a1b1e';

    return {
      animationDuration: 250,
      grid: { top: 14, right: 12, bottom: 24, left: 42 },
      tooltip: {
        trigger: 'axis',
        axisPointer: { type: 'shadow' },
        backgroundColor: tooltipBg,
        borderColor: tooltipBorder,
        textStyle: { color: tooltipText, fontSize: 12 },
      },
      xAxis: {
        type: 'category',
        data: buckets.map((b) => formatAxisLabel(b.startMs, multiDay)),
        axisLine: { lineStyle: { color: splitLine } },
        axisTick: { show: false },
        axisLabel: { color: textColor, fontSize: 10, hideOverlap: true },
      },
      yAxis: {
        type: 'value',
        minInterval: 1,
        axisLabel: { color: textColor, fontSize: 10 },
        splitLine: { lineStyle: { color: splitLine, type: 'dashed' } },
      },
      series: [
        { name: 'Allowed / solved', type: 'bar', stack: 'ev', itemStyle: { color: '#0ca678' }, data: buckets.map((b) => b.allowed) },
        { name: 'Challenged', type: 'bar', stack: 'ev', itemStyle: { color: '#d97706' }, data: buckets.map((b) => b.challenged) },
        { name: 'Denied / dropped', type: 'bar', stack: 'ev', itemStyle: { color: '#e03131' }, data: buckets.map((b) => b.denied) },
        { name: 'Other', type: 'bar', stack: 'ev', itemStyle: { color: '#64748b', borderRadius: [2, 2, 0, 0] }, data: buckets.map((b) => b.other) },
      ],
    };
  }, [buckets, multiDay, isDark]);

  const handleClick = (params: ECElementEvent) => {
    if (!onSelectBucket || typeof params.dataIndex !== 'number') return;
    const b = buckets[params.dataIndex];
    if (b) {
      onSelectBucket(new Date(b.startMs).toISOString(), new Date(b.endMs).toISOString());
    }
  };

  const backend = historyConfig?.backend ?? 'memory';
  const persistent = isPersistentHistoryBackend(backend);
  const samplePct = effectiveAllowedSamplePercent(historyConfig);
  const samplingNotice =
    samplePct === 0
      ? 'Allowed visits are not saved in event history (counts show recorded events only).'
      : samplePct < 100
        ? `Allowed visits are sampled at ${samplePct}% in history; challenges and denials are recorded in full.`
        : null;

  return (
    <SectionCard
      title={
        <Group gap="xs" align="center">
          <span>Activity timeline</span>
          <Badge size="xs" variant="default">{formatBucketStep(bucketMs)} bars</Badge>
          {loading && <Loader size={12} />}
        </Group>
      }
      rightSection={
        <Group gap="xs" wrap="wrap">
          <Badge size="xs" variant="light" color="teal">Allowed: {totals.allowed.toLocaleString()}</Badge>
          <Badge size="xs" variant="light" color="yellow">Challenged: {totals.challenged.toLocaleString()}</Badge>
          <Badge size="xs" variant="light" color="red">Blocked / dropped: {totals.denied.toLocaleString()}</Badge>
          {totals.other > 0 && <Badge size="xs" variant="default">Other: {totals.other.toLocaleString()}</Badge>}
        </Group>
      }
      footer={
        <>
          <Text size="xs" c="dimmed">
            {persistent
              ? `Stored in ${historyBackendLabel(backend)} history${isDatabaseHistoryBackend(backend) ? '' : ' on disk'}.`
              : 'In-memory event history only — restarts clear older bars.'}{' '}
            {samplingNotice ?? ''}
          </Text>
          {onOpenHistorySettings && (
            <Text size="xs" c="blue" fw={500} className="aegis-clickable-row" onClick={onOpenHistorySettings}>
              History settings
            </Text>
          )}
        </>
      }
    >
      <Stack gap="xs">
        {error && (
          <Alert color="yellow" variant="light" py="xs">
            <Text size="xs">{error}</Text>
          </Alert>
        )}

        {totals.total === 0 && !loading ? (
          <EmptyState title="No events in this time window" />
        ) : (
          <EChart option={option} height={150} onPointClick={handleClick} />
        )}
      </Stack>
    </SectionCard>
  );
}
