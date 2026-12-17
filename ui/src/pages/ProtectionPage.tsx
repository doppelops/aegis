import { Badge, Group, Tabs, Text } from '@mantine/core';
import { IconBug, IconFlame, IconKey, IconRadar2, IconShieldCog, IconShieldLock } from '@tabler/icons-react';
import { AegisConfig } from '../api/configTypes';
import type { ThrottleTarget } from '../utils/ruleActions';
import { ConfigPageHeader } from '../components/PageHeader';
import { ScoringPanel } from './protection/ScoringPanel';
import { RateLimitsPanel } from './protection/RateLimitsPanel';
import { FeedsPanel } from './protection/FeedsPanel';
import { TrapsPanel } from './protection/TrapsPanel';
import { WafPanel } from './protection/WafPanel';
import { BotAuthPanel } from './protection/BotAuthPanel';

export type ProtectionTab = 'scoring' | 'ratelimits' | 'feeds' | 'traps' | 'waf' | 'bots';

interface Props {
  draft: AegisConfig | null;
  dirty: boolean;
  canApply: boolean;
  isAdmin?: boolean;
  saving: boolean;
  activeTab: ProtectionTab;
  onTabChange: (tab: ProtectionTab) => void;
  onChange: (updater: (c: AegisConfig) => void) => void;
  onSave: () => void;
  onValidate: () => void;
  onDiscard: () => void;
  /** Opens the rule builder with a Block rule on a bot's User-Agent. */
  onBlockBot?: (ua: string) => void;
  onThrottleBot?: (target: ThrottleTarget) => void;
}

export function ProtectionPage({
  draft,
  dirty,
  canApply,
  isAdmin = true,
  saving,
  activeTab,
  onTabChange,
  onChange,
  onSave,
  onValidate,
  onDiscard,
  onBlockBot,
  onThrottleBot,
}: Props) {
  if (!draft) return <Text c="dimmed">Loading protection settings...</Text>;

  const bucketCount = draft.behavior?.buckets?.length ?? 0;
  const feedCount = draft.feeds?.length ?? 0;
  const trapsEnabled = Boolean(draft.traps?.enabled);
  const wafEnabled = Boolean(draft.waf?.enabled);
  const wafMode = draft.waf?.mode === 'enforce' ? 'enforce' : 'observe';
  const botEnabled = Boolean(draft.web_bot_auth?.enabled);

  return (
    <div className="aegis-page">
      <ConfigPageHeader
        title="Protection"
        description="Global scoring, challenges, rate limits, IP lists, traps, firewall, and bot signature settings shared across all routes."
        dirty={dirty}
        canApply={canApply}
        canValidate={isAdmin}
        saving={saving}
        onValidate={onValidate}
        onSave={onSave}
        onDiscard={onDiscard}
      />

      <Tabs value={activeTab} onChange={(v) => v && onTabChange(v as ProtectionTab)}>
        <Tabs.List mb="md">
          <Tabs.Tab value="scoring" leftSection={<IconShieldCog size={15} />}>
            <Group gap={6} wrap="nowrap">
              <span>Scoring &amp; challenges</span>
              <Badge size="xs" variant="light" color={draft.server.enforcement === 'enforce' ? 'teal' : 'blue'}>
                {draft.server.enforcement === 'shadow' ? 'Watch only' : 'Enforce'}
              </Badge>
            </Group>
          </Tabs.Tab>
          <Tabs.Tab value="ratelimits" leftSection={<IconFlame size={15} />}>
            <Group gap={6} wrap="nowrap">
              <span>Rate limits</span>
              <Badge size="xs" variant="default">
                {draft.behavior?.enabled ? bucketCount : 'Off'}
              </Badge>
            </Group>
          </Tabs.Tab>
          <Tabs.Tab value="feeds" leftSection={<IconRadar2 size={15} />}>
            <Group gap={6} wrap="nowrap">
              <span>IP lists</span>
              {feedCount > 0 && (
                <Badge size="xs" variant="default">
                  {feedCount}
                </Badge>
              )}
            </Group>
          </Tabs.Tab>
          <Tabs.Tab value="traps" leftSection={<IconBug size={15} />}>
            <Group gap={6} wrap="nowrap">
              <span>Trap paths</span>
              <Badge size="xs" variant="default">
                {trapsEnabled ? 'On' : 'Off'}
              </Badge>
            </Group>
          </Tabs.Tab>
          <Tabs.Tab value="waf" leftSection={<IconShieldLock size={15} />}>
            <Group gap={6} wrap="nowrap">
              <span>Web firewall</span>
              <Badge size="xs" variant={wafEnabled ? 'light' : 'default'} color={!wafEnabled ? 'gray' : wafMode === 'enforce' ? 'teal' : 'blue'}>
                {!wafEnabled ? 'Off' : wafMode === 'enforce' ? 'Enforce' : 'Watch only'}
              </Badge>
            </Group>
          </Tabs.Tab>
          <Tabs.Tab value="bots" leftSection={<IconKey size={15} />}>
            <Group gap={6} wrap="nowrap">
              <span>Bot signatures</span>
              <Badge size="xs" variant="default">
                {botEnabled ? 'On' : 'Off'}
              </Badge>
            </Group>
          </Tabs.Tab>
        </Tabs.List>

        <Tabs.Panel value="scoring">
          <ScoringPanel draft={draft} onChange={onChange} />
        </Tabs.Panel>
        <Tabs.Panel value="ratelimits">
          <RateLimitsPanel draft={draft} onChange={onChange} />
        </Tabs.Panel>
        <Tabs.Panel value="feeds">
          <FeedsPanel draft={draft} onChange={onChange} onBlockBot={onBlockBot} onThrottleBot={onThrottleBot} />
        </Tabs.Panel>
        <Tabs.Panel value="traps">
          <TrapsPanel draft={draft} onChange={onChange} />
        </Tabs.Panel>
        <Tabs.Panel value="waf">
          <WafPanel draft={draft} onChange={onChange} />
        </Tabs.Panel>
        <Tabs.Panel value="bots">
          <BotAuthPanel draft={draft} onChange={onChange} />
        </Tabs.Panel>
      </Tabs>
    </div>
  );
}
