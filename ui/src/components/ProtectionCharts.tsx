import { useMemo } from 'react';
import {
  Badge,
  Box,
  Group,
  Progress,
  Stack,
  Text,
  Tooltip,
  UnstyledButton,
  useComputedColorScheme,
} from '@mantine/core';
import type { ECElementEvent, EChartsCoreOption } from 'echarts/core';
import { SummaryCountry, SummaryMethod, SummaryTimelineBucket } from '../api/client';
import { EChart } from './EChart';

const METHOD_COLORS: Record<string, string> = {
  pow_wall: '#fd7e14',
  automation: '#e64980',
  interaction: '#d6336c',
  ladder: '#f76707',
  waf: '#fa5252',
  traps: '#be4bdb',
  threat_feeds: '#e8590c',
  datacenter: '#7950f2',
  impersonation: '#fab005',
  rate_limit: '#4c6ef5',
  policy_scoring: '#868e96',
};

const METHOD_SEARCH_HINTS: Record<string, string> = {
  pow_wall: 'challenge',
  automation: 'automation',
  interaction: 'interaction-',
  ladder: 'stepup',
  waf: 'waf:',
  traps: 'trap',
  threat_feeds: 'feed:',
  datacenter: 'datacenter',
  impersonation: 'impersonation',
  rate_limit: 'behavior:',
  policy_scoring: 'score',
};

function formatBucketLabel(iso: string, multiDay: boolean): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  if (multiDay) {
    return d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false });
  }
  return d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', hour12: false });
}

interface TimelineProps {
  timeline: SummaryTimelineBucket[];
  showRouter: boolean;
  multiDay: boolean;
  height?: number;
}

export function ProtectionTimelineChart({ timeline, showRouter, multiDay, height = 260 }: TimelineProps) {
  const scheme = useComputedColorScheme('dark', { getInitialValueInEffect: true });
  const isDark = scheme === 'dark';

  const option = useMemo<EChartsCoreOption>(() => {
    const textColor = isDark ? '#909296' : '#5c5f66';
    const splitLine = isDark ? 'rgba(255,255,255,0.08)' : 'rgba(0,0,0,0.07)';
    const tooltipBg = isDark ? '#1f2128' : '#ffffff';
    const tooltipBorder = isDark ? '#373a40' : '#dee2e6';
    const tooltipText = isDark ? '#f1f3f5' : '#1a1b1e';

    const labels = timeline.map((b) => formatBucketLabel(b.bucket, multiDay));
    const allowed = timeline.map((b) => b.allowed);
    const challenged = timeline.map((b) => b.challenged);
    const blocked = timeline.map((b) => b.blocked);
    const router = timeline.map((b) => b.router_drops);

    const series: Record<string, unknown>[] = [
      {
        name: 'Allowed',
        type: 'line',
        stack: 'web',
        smooth: 0.3,
        showSymbol: false,
        lineStyle: { width: 2, color: '#12b886' },
        itemStyle: { color: '#12b886' },
        areaStyle: {
          color: {
            type: 'linear',
            x: 0,
            y: 0,
            x2: 0,
            y2: 1,
            colorStops: [
              { offset: 0, color: 'rgba(18, 184, 134, 0.34)' },
              { offset: 1, color: 'rgba(18, 184, 134, 0.03)' },
            ],
          },
        },
        data: allowed,
      },
      {
        name: 'Challenged (PoW)',
        type: 'line',
        stack: 'web',
        smooth: 0.3,
        showSymbol: false,
        lineStyle: { width: 2, color: '#fd7e14' },
        itemStyle: { color: '#fd7e14' },
        areaStyle: {
          color: {
            type: 'linear',
            x: 0,
            y: 0,
            x2: 0,
            y2: 1,
            colorStops: [
              { offset: 0, color: 'rgba(253, 126, 20, 0.42)' },
              { offset: 1, color: 'rgba(253, 126, 20, 0.05)' },
            ],
          },
        },
        data: challenged,
      },
      {
        name: 'Web Blocked',
        type: 'line',
        stack: 'web',
        smooth: 0.3,
        showSymbol: false,
        lineStyle: { width: 2, color: '#fa5252' },
        itemStyle: { color: '#fa5252' },
        areaStyle: {
          color: {
            type: 'linear',
            x: 0,
            y: 0,
            x2: 0,
            y2: 1,
            colorStops: [
              { offset: 0, color: 'rgba(250, 82, 82, 0.48)' },
              { offset: 1, color: 'rgba(250, 82, 82, 0.06)' },
            ],
          },
        },
        data: blocked,
      },
    ];

    if (showRouter) {
      series.push({
        name: 'Router Drops',
        type: 'line',
        yAxisIndex: 1,
        smooth: 0.25,
        showSymbol: false,
        lineStyle: { width: 1.8, type: 'dashed', color: '#7950f2' },
        itemStyle: { color: '#7950f2' },
        data: router,
      });
    }

    const yAxes: Record<string, unknown>[] = [
      {
        type: 'value',
        name: 'Web',
        nameTextStyle: { color: textColor, fontSize: 11, padding: [0, 0, 0, -16] },
        minInterval: 1,
        axisLabel: { color: textColor, fontSize: 11 },
        splitLine: { lineStyle: { color: splitLine, type: 'dashed' } },
      },
    ];
    if (showRouter) {
      yAxes.push({
        type: 'value',
        name: 'Router',
        nameTextStyle: { color: '#7950f2', fontSize: 11 },
        minInterval: 1,
        axisLabel: { color: '#7950f2', fontSize: 11 },
        splitLine: { show: false },
      });
    }

    return {
      animationDuration: 350,
      grid: { top: 34, right: showRouter ? 46 : 16, bottom: 28, left: 42 },
      tooltip: {
        trigger: 'axis',
        backgroundColor: tooltipBg,
        borderColor: tooltipBorder,
        textStyle: { color: tooltipText, fontSize: 12 },
        axisPointer: { type: 'cross', lineStyle: { color: textColor, width: 1, type: 'dashed' } },
      },
      legend: {
        top: 0,
        right: 0,
        itemWidth: 12,
        itemHeight: 8,
        textStyle: { color: textColor, fontSize: 11 },
      },
      xAxis: {
        type: 'category',
        boundaryGap: false,
        data: labels,
        axisLine: { lineStyle: { color: splitLine } },
        axisTick: { show: false },
        axisLabel: { color: textColor, fontSize: 11, hideOverlap: true },
      },
      yAxis: yAxes,
      series,
    };
  }, [timeline, showRouter, multiDay, isDark]);

  if (timeline.length === 0) {
    return (
      <Box py="xl" ta="center">
        <Text size="sm" c="dimmed">
          No traffic timeline data for this window yet.
        </Text>
      </Box>
    );
  }

  return <EChart option={option} height={height} />;
}

interface MethodsProps {
  methods: SummaryMethod[];
  onSelectMethod?: (searchHint: string) => void;
}

export function MethodsBreakdown({ methods, onSelectMethod }: MethodsProps) {
  const scheme = useComputedColorScheme('dark', { getInitialValueInEffect: true });
  const isDark = scheme === 'dark';

  const active = useMemo(
    () =>
      methods
        .filter((m) => m.blocked > 0 || m.observed > 0)
        .sort((a, b) => b.blocked - a.blocked || b.observed - a.observed),
    [methods],
  );

  const totalBlocked = useMemo(() => active.reduce((acc, m) => acc + m.blocked, 0), [active]);

  const donutOption = useMemo<EChartsCoreOption>(() => {
    const tooltipBg = isDark ? '#1f2128' : '#ffffff';
    const tooltipBorder = isDark ? '#373a40' : '#dee2e6';
    const tooltipText = isDark ? '#f1f3f5' : '#1a1b1e';
    const borderColor = isDark ? '#1a1b1e' : '#ffffff';

    const pieData = active
      .filter((m) => m.blocked > 0)
      .map((m) => ({
        name: m.label,
        value: m.blocked,
        methodId: m.id,
        itemStyle: { color: METHOD_COLORS[m.id] ?? '#868e96' },
      }));

    return {
      animationDuration: 350,
      tooltip: {
        trigger: 'item',
        backgroundColor: tooltipBg,
        borderColor: tooltipBorder,
        textStyle: { color: tooltipText, fontSize: 12 },
        formatter: '{b}: <b>{c}</b> ({d}%)',
      },
      series: [
        {
          type: 'pie',
          radius: ['58%', '84%'],
          center: ['50%', '50%'],
          avoidLabelOverlap: true,
          itemStyle: { borderRadius: 4, borderColor, borderWidth: 2 },
          label: { show: false },
          emphasis: { scale: true, scaleSize: 4 },
          data: pieData.length > 0 ? pieData : [{ name: 'No blocks', value: 1, itemStyle: { color: isDark ? '#2c2e33' : '#e9ecef' } }],
        },
      ],
    };
  }, [active, isDark]);

  const handlePieClick = (params: ECElementEvent) => {
    const data = params.data as { methodId?: string } | undefined;
    if (data?.methodId && onSelectMethod) {
      onSelectMethod(METHOD_SEARCH_HINTS[data.methodId] ?? data.methodId);
    }
  };

  if (active.length === 0) {
    return (
      <Box py="lg" ta="center">
        <Text size="sm" c="dimmed">
          No web threats stopped in this window yet.
        </Text>
      </Box>
    );
  }

  return (
    <Stack gap="sm">
      <Box pos="relative" h={155}>
        <EChart option={donutOption} height={155} onPointClick={handlePieClick} />
        <Box
          pos="absolute"
          top="50%"
          left="50%"
          style={{ transform: 'translate(-50%, -50%)', pointerEvents: 'none', textAlign: 'center' }}
        >
          <Text size="lg" fw={800} lh={1.1}>
            {totalBlocked.toLocaleString()}
          </Text>
          <Text size="10px" tt="uppercase" fw={700} c="dimmed">
            stopped
          </Text>
        </Box>
      </Box>

      <Stack gap={6}>
        {active.map((m) => {
          const pct = totalBlocked > 0 ? Math.round((m.blocked / totalBlocked) * 100) : 0;
          const color = METHOD_COLORS[m.id] ?? '#868e96';
          return (
            <Tooltip key={m.id} label="Click to inspect matching events" withArrow openDelay={300}>
              <UnstyledButton
                onClick={() => onSelectMethod?.(METHOD_SEARCH_HINTS[m.id] ?? m.id)}
                style={{ width: '100%', padding: '3px 4px', borderRadius: 6 }}
              >
                <Group justify="space-between" wrap="nowrap" gap="xs" mb={3}>
                  <Group gap={6} wrap="nowrap" style={{ minWidth: 0 }}>
                    <Box w={8} h={8} style={{ borderRadius: '50%', background: color, flexShrink: 0 }} />
                    <Text size="xs" fw={600} truncate="end">
                      {m.label}
                    </Text>
                  </Group>
                  <Group gap={6} wrap="nowrap" style={{ flexShrink: 0 }}>
                    {m.observed > 0 && (
                      <Badge size="xs" variant="light" color="yellow">
                        {m.observed.toLocaleString()} obs
                      </Badge>
                    )}
                    <Text size="xs" fw={700} ff="monospace">
                      {m.blocked.toLocaleString()}
                    </Text>
                  </Group>
                </Group>
                <Progress value={Math.max(pct, m.blocked > 0 ? 3 : 0)} size={5} radius="xl" color={color} />
              </UnstyledButton>
            </Tooltip>
          );
        })}
      </Stack>
    </Stack>
  );
}

interface CountriesProps {
  countries: SummaryCountry[];
  onSelectCountry?: (country: string) => void;
  height?: number;
}

export function TopCountriesChart({ countries, onSelectCountry, height = 220 }: CountriesProps) {
  const scheme = useComputedColorScheme('dark', { getInitialValueInEffect: true });
  const isDark = scheme === 'dark';

  const top = useMemo(() => countries.slice(0, 8).reverse(), [countries]);

  const option = useMemo<EChartsCoreOption>(() => {
    const textColor = isDark ? '#909296' : '#5c5f66';
    const splitLine = isDark ? 'rgba(255,255,255,0.07)' : 'rgba(0,0,0,0.06)';
    const tooltipBg = isDark ? '#1f2128' : '#ffffff';
    const tooltipBorder = isDark ? '#373a40' : '#dee2e6';
    const tooltipText = isDark ? '#f1f3f5' : '#1a1b1e';

    return {
      animationDuration: 300,
      grid: { top: 24, right: 16, bottom: 20, left: 40 },
      tooltip: {
        trigger: 'axis',
        axisPointer: { type: 'shadow' },
        backgroundColor: tooltipBg,
        borderColor: tooltipBorder,
        textStyle: { color: tooltipText, fontSize: 12 },
      },
      legend: {
        top: 0,
        right: 0,
        itemWidth: 10,
        itemHeight: 8,
        textStyle: { color: textColor, fontSize: 11 },
      },
      xAxis: {
        type: 'value',
        minInterval: 1,
        axisLabel: { color: textColor, fontSize: 11 },
        splitLine: { lineStyle: { color: splitLine, type: 'dashed' } },
      },
      yAxis: {
        type: 'category',
        data: top.map((c) => c.country),
        axisLine: { show: false },
        axisTick: { show: false },
        axisLabel: { color: textColor, fontSize: 11, fontWeight: 600 },
      },
      series: [
        {
          name: 'Blocked',
          type: 'bar',
          stack: 'cc',
          barMaxWidth: 14,
          itemStyle: { color: '#fa5252', borderRadius: [0, 3, 3, 0] },
          data: top.map((c) => c.blocked),
        },
        {
          name: 'Challenged',
          type: 'bar',
          stack: 'cc',
          barMaxWidth: 14,
          itemStyle: { color: '#fd7e14', borderRadius: [0, 3, 3, 0] },
          data: top.map((c) => c.challenged),
        },
      ],
    };
  }, [top, isDark]);

  if (top.length === 0) {
    return (
      <Box py="lg" ta="center">
        <Text size="sm" c="dimmed">
          No country data recorded in this window yet.
        </Text>
      </Box>
    );
  }

  return (
    <EChart
      option={option}
      height={height}
      onPointClick={(params) => {
        if (typeof params.name === 'string' && onSelectCountry) {
          onSelectCountry(params.name);
        }
      }}
    />
  );
}
