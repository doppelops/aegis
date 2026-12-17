import { useState } from 'react';
import {
  ActionIcon,
  Anchor,
  Button,
  Code,
  Divider,
  Group,
  Modal,
  SegmentedControl,
  Select,
  SimpleGrid,
  Stack,
  Switch,
  Table,
  Text,
  Textarea,
  TextInput,
  Tooltip,
} from '@mantine/core';
import { useDisclosure } from '@mantine/hooks';
import { IconPlus, IconTrash } from '@tabler/icons-react';
import { AegisConfig, FeedConfig } from '../../api/configTypes';
import { FieldLabel } from '../../components/FieldLabel';
import { EmptyState, GroupHeading, SectionCard, StatusBadge, SemanticTone } from '../../components/ui';
import { DatacenterAction } from './DatacenterAction';
import type { ThrottleTarget } from '../../utils/ruleActions';

interface Props {
  draft: AegisConfig;
  onChange: (updater: (c: AegisConfig) => void) => void;
  /** Opens the rule builder with a Block rule on this User-Agent text. */
  onBlockBot?: (ua: string) => void;
  /** Opens crawler throttling (only when the crawler_throttle add-on is writable). */
  onThrottleBot?: (target: ThrottleTarget) => void;
}

interface PresetDef {
  preset: string;
  label: string;
  desc: string;
  sync: string;
  /** The bot's User-Agent token, for Block and Throttle once it is no longer always allowed. */
  ua?: string;
}

const THREAT_PRESETS: PresetDef[] = [
  { preset: 'spamhaus-drop', label: 'Spamhaus DROP (IPv4)', desc: 'Hijacked and criminal-controlled IPv4 networks.', sync: '6h' },
  { preset: 'spamhaus-dropv6', label: 'Spamhaus DROP (IPv6)', desc: 'Hijacked and criminal-controlled IPv6 networks.', sync: '6h' },
  { preset: 'emergingthreats-compromised', label: 'Emerging Threats Compromised IPs', desc: 'Known compromised hosts from Proofpoint.', sync: '6h' },
  { preset: 'cins-army', label: 'CINS Army', desc: 'Active scanners and attack sources from CINS Score.', sync: '6h' },
];

const DATACENTER_PRESETS: PresetDef[] = [
  { preset: 'datacenters-ipv4', label: 'X4BNet Datacenter IPv4', desc: 'Cloud hosting and datacenter IPv4 ranges.', sync: '12h' },
  { preset: 'server-ips', label: 'Cloud & Server IP Ranges', desc: 'Major cloud and server hosting networks (AWS, GCP, Azure, etc.).', sync: '12h' },
];

const SEARCH_CRAWLER_PRESETS: PresetDef[] = [
  { preset: 'googlebot', label: 'Googlebot', desc: 'Official Google Search IP ranges. Impostors from other IPs are flagged.', sync: '12h', ua: 'Googlebot' },
  { preset: 'bingbot', label: 'Bingbot', desc: 'Official Microsoft Bing IP ranges. Impostors from other IPs are flagged.', sync: '12h', ua: 'bingbot' },
  { preset: 'applebot', label: 'Applebot', desc: 'Official Apple Search and Siri IP ranges. Impostors are flagged.', sync: '12h', ua: 'Applebot' },
  { preset: 'openai-searchbot', label: 'OpenAI SearchBot', desc: 'Official ChatGPT Search indexing IP ranges.', sync: '12h', ua: 'OAI-SearchBot' },
  { preset: 'perplexitybot', label: 'PerplexityBot', desc: 'Official Perplexity Search IP ranges.', sync: '12h', ua: 'PerplexityBot' },
];

const AI_BOT_PRESETS: PresetDef[] = [
  { preset: 'openai-gptbot', label: 'GPTBot (OpenAI training)', desc: 'Collects pages to train AI models. Leave off to let normal rules challenge it.', sync: '12h', ua: 'GPTBot' },
  { preset: 'openai-chatgpt-user', label: 'ChatGPT-User (assistant)', desc: 'Fetches a page when a person asks ChatGPT about it.', sync: '12h', ua: 'ChatGPT-User' },
  { preset: 'perplexity-user', label: 'Perplexity-User (assistant)', desc: 'Fetches a page when a person asks Perplexity about it.', sync: '12h', ua: 'Perplexity-User' },
];

const BUILTIN_IDS = new Set([
  ...THREAT_PRESETS,
  ...DATACENTER_PRESETS,
  ...SEARCH_CRAWLER_PRESETS,
  ...AI_BOT_PRESETS,
].map((p) => p.preset));

const isDatacenterFeed = (f: FeedConfig) =>
  f.kind === 'datacenter' || DATACENTER_PRESETS.some((p) => p.preset === f.preset);

function customActionMeta(kind: string): { label: string; tone: SemanticTone } {
  if (kind === 'safelist') return { label: 'Always allow', tone: 'allow' };
  if (kind === 'blocklist') return { label: 'Block (403)', tone: 'block' };
  if (kind === 'challengelist') return { label: 'Challenge (PoW)', tone: 'challenge' };
  if (kind === 'datacenter') return { label: 'Datacenter', tone: 'tag' };
  return { label: kind || 'Default', tone: 'neutral' };
}

export function FeedsPanel({ draft, onChange, onBlockBot, onThrottleBot }: Props) {
  const [customOpen, { open: openCustom, close: closeCustom }] = useDisclosure(false);

  const [name, setName] = useState('');
  const [feedType, setFeedType] = useState('inline');
  const [kind, setKind] = useState('blocklist');
  const [format, setFormat] = useState('cidr');
  const [url, setUrl] = useState('');
  const [cidrs, setCidrs] = useState('');
  const [refresh, setRefresh] = useState('12h');

  const feeds = draft.feeds ?? [];
  const customFeeds = feeds
    .map((f, idx) => ({ f, idx }))
    .filter(({ f }) => !f.preset || !BUILTIN_IDS.has(f.preset));

  const safelisted = feeds
    .filter((f) => f.kind === 'safelist' || SEARCH_CRAWLER_PRESETS.some((p) => p.preset === f.preset))
    .map((f) => f.name || f.preset || '');

  const updateFeeds = (fn: (list: FeedConfig[]) => FeedConfig[]) => {
    onChange((c) => {
      c.feeds = fn(c.feeds ?? []);
    });
  };

  const togglePreset = (preset: string, defaultKind: string | null, enabled: boolean) => {
    updateFeeds((list) => {
      if (!enabled) return list.filter((f) => f.preset !== preset);
      if (list.some((f) => f.preset === preset)) return list;
      return defaultKind ? [...list, { name: preset, preset, kind: defaultKind }] : [...list, { name: preset, preset }];
    });
  };

  const setPresetKind = (preset: string, nextKind: string) => {
    updateFeeds((list) => list.map((f) => (f.preset === preset ? { ...f, kind: nextKind } : f)));
  };

  const setCustomKind = (idx: number, nextKind: string) => {
    updateFeeds((list) => list.map((f, i) => (i === idx ? { ...f, kind: nextKind } : f)));
  };

  const addCustomFeed = (e: React.FormEvent) => {
    e.preventDefault();
    const f: FeedConfig = { name: name.trim(), type: feedType, kind };
    if (feedType === 'inline') {
      f.cidrs = cidrs
        .split(/[\n,]/)
        .map((s) => s.trim())
        .filter(Boolean);
    } else {
      f.url = url.trim();
      f.format = format;
      if (refresh.trim()) f.refresh_interval = refresh.trim();
    }
    updateFeeds((list) => [...list, f]);
    setName('');
    setUrl('');
    setCidrs('');
    closeCustom();
  };

  const activeThreats = THREAT_PRESETS.filter((p) => feeds.some((f) => f.preset === p.preset)).length;
  const activeDatacenters = DATACENTER_PRESETS.filter((p) => feeds.some((f) => f.preset === p.preset)).length;
  const activeAllowed = [...SEARCH_CRAWLER_PRESETS, ...AI_BOT_PRESETS].filter((p) => feeds.some((f) => f.preset === p.preset)).length;

  return (
    <div className="aegis-page">
      <SectionCard
        title="Threat blocklists"
        description="Public lists of hijacked networks and active attack sources. Choose whether to block them outright or require a browser challenge."
        rightSection={<StatusBadge tone={activeThreats > 0 ? 'block' : 'off'}>{activeThreats} of {THREAT_PRESETS.length} on</StatusBadge>}
        flush
      >
        <div className="aegis-table-wrap">
          <Table highlightOnHover>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>List</Table.Th>
                <Table.Th w={210}>When matched</Table.Th>
                <Table.Th w={90}>Sync</Table.Th>
                <Table.Th w={72}>On</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {THREAT_PRESETS.map((p) => {
                const entry = feeds.find((f) => f.preset === p.preset);
                const mode = entry?.kind === 'challengelist' ? 'challengelist' : 'blocklist';
                return (
                  <Table.Tr key={p.preset}>
                    <Table.Td>
                      <Text size="sm" fw={500}>{p.label}</Text>
                      <Text size="xs" c="dimmed">{p.desc}</Text>
                    </Table.Td>
                    <Table.Td>
                      {entry ? (
                        <SegmentedControl
                          size="xs"
                          value={mode}
                          onChange={(v) => setPresetKind(p.preset, v)}
                          data={[
                            { value: 'blocklist', label: 'Block (403)' },
                            { value: 'challengelist', label: 'Challenge' },
                          ]}
                        />
                      ) : (
                        <StatusBadge size="xs" tone="off">Off</StatusBadge>
                      )}
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs" ff="monospace" c="dimmed">{p.sync}</Text>
                    </Table.Td>
                    <Table.Td>
                      <Switch
                        aria-label={p.label}
                        checked={Boolean(entry)}
                        onChange={(e) => togglePreset(p.preset, 'blocklist', e.currentTarget.checked)}
                      />
                    </Table.Td>
                  </Table.Tr>
                );
              })}
            </Table.Tbody>
          </Table>
        </div>
      </SectionCard>

      <SectionCard
        title="Cloud & datacenter IPs"
        description="Identifies visitors coming from cloud servers (AWS, GCP, Azure, hosting providers) instead of home or mobile networks."
        rightSection={<StatusBadge tone={activeDatacenters > 0 ? 'watch' : 'off'}>{activeDatacenters} of {DATACENTER_PRESETS.length} on</StatusBadge>}
        flush
      >
        <div className="aegis-table-wrap">
          <Table highlightOnHover>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>List</Table.Th>
                <Table.Th w={140}>Status</Table.Th>
                <Table.Th w={90}>Sync</Table.Th>
                <Table.Th w={72}>On</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {DATACENTER_PRESETS.map((p) => {
                const active = feeds.some((f) => f.preset === p.preset);
                return (
                  <Table.Tr key={p.preset}>
                    <Table.Td>
                      <Text size="sm" fw={500}>{p.label}</Text>
                      <Text size="xs" c="dimmed">{p.desc}</Text>
                    </Table.Td>
                    <Table.Td>
                      <StatusBadge size="xs" tone={active ? 'watch' : 'off'}>
                        {active ? 'Active' : 'Off'}
                      </StatusBadge>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs" ff="monospace" c="dimmed">{p.sync}</Text>
                    </Table.Td>
                    <Table.Td>
                      <Switch
                        aria-label={p.label}
                        checked={active}
                        onChange={(e) => togglePreset(p.preset, 'datacenter', e.currentTarget.checked)}
                      />
                    </Table.Td>
                  </Table.Tr>
                );
              })}
            </Table.Tbody>
          </Table>
        </div>
        {feeds.some(isDatacenterFeed) && (
          <>
            <Divider />
            <div className="aegis-section-body">
              <DatacenterAction draft={draft} onChange={onChange} safelisted={safelisted} />
            </div>
          </>
        )}
      </SectionCard>

      <SectionCard
        title="Allowed search & AI bots"
        description="Major crawlers publish the IP ranges they use. On: verified requests from that bot skip every check. Off only removes that pass: the bot then meets your normal rules like any visitor, which may let it through. It is not blocked. To stop or slow it, turn it off and use Block or Throttle."
        rightSection={<StatusBadge tone={activeAllowed > 0 ? 'allow' : 'off'}>{activeAllowed} allowed</StatusBadge>}
        flush
      >
        <div className="aegis-subsection-header">
          <GroupHeading>Search engines</GroupHeading>
        </div>
        <CrawlerTable
          heading="Crawler"
          presets={SEARCH_CRAWLER_PRESETS}
          feeds={feeds}
          onToggle={(preset, on) => togglePreset(preset, null, on)}
          onBlockBot={onBlockBot}
          onThrottleBot={onThrottleBot}
        />

        <Divider />
        <div className="aegis-subsection-header">
          <GroupHeading>AI crawlers &amp; assistants (optional)</GroupHeading>
          <Text size="xs" c="dimmed" mt={4}>
            Off by default. Turning one on bypasses challenges for verified IPs from that provider.
          </Text>
        </div>
        <CrawlerTable
          heading="Bot"
          presets={AI_BOT_PRESETS}
          feeds={feeds}
          onToggle={(preset, on) => togglePreset(preset, 'safelist', on)}
          onBlockBot={onBlockBot}
          onThrottleBot={onThrottleBot}
        />
      </SectionCard>

      <SectionCard
        title="Custom IP lists"
        description="Your own IP ranges or remote HTTPS lists (such as office IPs to always allow, custom blocklists, or extra crawler IP feeds)."
        rightSection={
          <Button size="xs" leftSection={<IconPlus size={14} />} onClick={openCustom}>
            Add custom list
          </Button>
        }
        flush
      >
        {customFeeds.length === 0 ? (
          <EmptyState
            title="No custom IP lists yet"
            description="Add inline IP addresses/CIDRs or subscribe to any remote HTTPS JSON or plain-text CIDR list."
          />
        ) : (
          <div className="aegis-table-wrap">
            <Table highlightOnHover>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Name</Table.Th>
                  <Table.Th w={180}>Action</Table.Th>
                  <Table.Th>Source</Table.Th>
                  <Table.Th w={64}>Remove</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {customFeeds.map(({ f, idx }) => {
                  const meta = customActionMeta(f.kind ?? '');
                  return (
                    <Table.Tr key={`${f.name || f.preset || idx}-${idx}`}>
                      <Table.Td>
                        <Text size="sm" fw={500}>{f.name || f.preset || `list-${idx + 1}`}</Text>
                      </Table.Td>
                      <Table.Td>
                        <Select
                          size="xs"
                          value={f.kind || 'blocklist'}
                          allowDeselect={false}
                          data={[
                            { value: 'safelist', label: 'Always allow' },
                            { value: 'blocklist', label: 'Block (403)' },
                            { value: 'challengelist', label: 'Challenge (PoW)' },
                            { value: 'datacenter', label: 'Datacenter' },
                          ]}
                          onChange={(v) => v && setCustomKind(idx, v)}
                          aria-label={`Action for ${f.name}`}
                        />
                      </Table.Td>
                      <Table.Td>
                        {f.url ? (
                          <Group gap="xs" wrap="nowrap">
                            <Text size="xs" ff="monospace" truncate="end" maw={360}>
                              {f.url}
                            </Text>
                            {f.refresh_interval && (
                              <Text size="xs" ff="monospace" c="dimmed">
                                sync {f.refresh_interval}
                              </Text>
                            )}
                          </Group>
                        ) : f.path ? (
                          <Text size="xs" ff="monospace" c="dimmed">
                            file: {f.path}
                          </Text>
                        ) : (
                          <Group gap="xs">
                            <StatusBadge size="xs" tone={meta.tone}>
                              {(f.cidrs ?? []).length} entries
                            </StatusBadge>
                            <Code>{(f.cidrs ?? []).slice(0, 3).join(', ')}{(f.cidrs?.length ?? 0) > 3 ? ', ...' : ''}</Code>
                          </Group>
                        )}
                      </Table.Td>
                      <Table.Td>
                        <Tooltip label="Remove list" withArrow>
                          <ActionIcon
                            color="red"
                            variant="subtle"
                            size="sm"
                            aria-label={`Remove ${f.name}`}
                            onClick={() => updateFeeds((list) => list.filter((_, i) => i !== idx))}
                          >
                            <IconTrash size={14} />
                          </ActionIcon>
                        </Tooltip>
                      </Table.Td>
                    </Table.Tr>
                  );
                })}
              </Table.Tbody>
            </Table>
          </div>
        )}
      </SectionCard>

      <Modal opened={customOpen} onClose={closeCustom} title="Add custom IP list" size="md">
        <form onSubmit={addCustomFeed}>
          <Stack gap="sm">
            <TextInput
              label={<FieldLabel label="Name" tip="Short name shown in logs and event details." />}
              placeholder="office-ips"
              value={name}
              onChange={(e) => setName(e.currentTarget.value)}
              required
            />
            <SimpleGrid cols={2}>
              <Select
                label={<FieldLabel label="Source" tip="Paste IP addresses directly or pull a list automatically over HTTPS." />}
                data={[
                  { value: 'inline', label: 'Paste IPs / CIDRs' },
                  { value: 'http', label: 'Remote HTTPS URL' },
                ]}
                value={feedType}
                allowDeselect={false}
                onChange={(v) => v && setFeedType(v)}
              />
              <Select
                label={<FieldLabel label="Action" tip="What Aegis does when a visitor IP matches this list." />}
                data={[
                  { value: 'safelist', label: 'Always allow' },
                  { value: 'blocklist', label: 'Block (403)' },
                  { value: 'challengelist', label: 'Challenge (PoW)' },
                  { value: 'datacenter', label: 'Tag as datacenter' },
                ]}
                value={kind}
                allowDeselect={false}
                onChange={(v) => v && setKind(v)}
              />
            </SimpleGrid>

            {feedType === 'inline' ? (
              <Textarea
                label={<FieldLabel label="IPs or CIDR ranges" tip="One IP or CIDR per line (for example 203.0.113.10/32 or 198.51.100.0/24)." />}
                placeholder={'203.0.113.10/32\n198.51.100.0/24'}
                minRows={4}
                value={cidrs}
                onChange={(e) => setCidrs(e.currentTarget.value)}
                required
              />
            ) : (
              <>
                <TextInput
                  label={<FieldLabel label="HTTPS URL" tip="Public HTTPS feed returning JSON prefixes or plain-text CIDRs." />}
                  placeholder="https://example.com/ip-ranges.json"
                  value={url}
                  onChange={(e) => setUrl(e.currentTarget.value)}
                  required
                />
                <SimpleGrid cols={2}>
                  <Select
                    label={<FieldLabel label="Format" tip="Plain text (one CIDR per line) or JSON prefix format (Google, OpenAI, Cloudflare)." />}
                    data={[
                      { value: 'cidr', label: 'Plain text CIDRs' },
                      { value: 'json', label: 'JSON prefixes' },
                    ]}
                    value={format}
                    allowDeselect={false}
                    onChange={(v) => v && setFormat(v)}
                  />
                  <TextInput
                    label={<FieldLabel label="Sync interval" tip="How often to refresh this URL (for example 6h or 12h)." />}
                    placeholder="12h"
                    value={refresh}
                    onChange={(e) => setRefresh(e.currentTarget.value)}
                  />
                </SimpleGrid>
              </>
            )}

            <Group justify="flex-end" mt="sm">
              <Button variant="default" onClick={closeCustom}>
                Cancel
              </Button>
              <Button type="submit">Add list</Button>
            </Group>
          </Stack>
        </form>
      </Modal>
    </div>
  );
}

interface CrawlerTableProps {
  heading: string;
  presets: PresetDef[];
  feeds: FeedConfig[];
  onToggle: (preset: string, on: boolean) => void;
  onBlockBot?: (ua: string) => void;
  onThrottleBot?: (target: ThrottleTarget) => void;
}

/** Allowed crawlers: an Always-allow switch per bot, and Block / Throttle once it meets normal rules. */
function CrawlerTable({ heading, presets, feeds, onToggle, onBlockBot, onThrottleBot }: CrawlerTableProps) {
  return (
    <div className="aegis-table-wrap">
      <Table highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>{heading}</Table.Th>
            <Table.Th w={190}>Action</Table.Th>
            <Table.Th w={90}>Sync</Table.Th>
            <Table.Th w={72}>Allow</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {presets.map((p) => {
            const active = feeds.some((f) => f.preset === p.preset);
            return (
              <Table.Tr key={p.preset} data-testid={`crawler-${p.preset}`}>
                <Table.Td>
                  <Text size="sm" fw={500}>{p.label}</Text>
                  <Text size="xs" c="dimmed">{p.desc}</Text>
                </Table.Td>
                <Table.Td>
                  <Tooltip
                    withArrow
                    multiline
                    w={260}
                    label={active ? 'Verified requests skip every check.' : 'No pass: scored, challenged or blocked by your rules like any visitor. Not blocked by this switch.'}
                  >
                    <StatusBadge size="xs" tone={active ? 'allow' : 'off'}>
                      {active ? 'Always allow' : 'Normal rules'}
                    </StatusBadge>
                  </Tooltip>
                  {!active && p.ua && (onBlockBot || onThrottleBot) && (
                    <Group gap={8} mt={4}>
                      {onBlockBot && (
                        <Anchor component="button" type="button" size="xs" c="red" onClick={() => onBlockBot(p.ua!)}>
                          Block...
                        </Anchor>
                      )}
                      {onThrottleBot && (
                        <Anchor component="button" type="button" size="xs" onClick={() => onThrottleBot({ name: p.preset, uaSubstring: p.ua, label: p.label })}>
                          Throttle...
                        </Anchor>
                      )}
                    </Group>
                  )}
                </Table.Td>
                <Table.Td>
                  <Text size="xs" ff="monospace" c="dimmed">{p.sync}</Text>
                </Table.Td>
                <Table.Td>
                  <Switch aria-label={p.label} checked={active} onChange={(e) => onToggle(p.preset, e.currentTarget.checked)} />
                </Table.Td>
              </Table.Tr>
            );
          })}
        </Table.Tbody>
      </Table>
    </div>
  );
}
