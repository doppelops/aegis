import { useState } from 'react';
import {
  ActionIcon,
  Badge,
  Button,
  Card,
  Code,
  Group,
  Modal,
  Paper,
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
import { DatacenterAction } from './DatacenterAction';

interface Props {
  draft: AegisConfig;
  onChange: (updater: (c: AegisConfig) => void) => void;
}

const VERIFIED_CRAWLERS = [
  { preset: 'googlebot', label: 'Googlebot', desc: 'Official Google search crawler IP ranges, synced every 12h.' },
  { preset: 'bingbot', label: 'Bingbot', desc: 'Official Microsoft Bing crawler IP ranges, synced every 12h.' },
  { preset: 'applebot', label: 'Applebot', desc: 'Official Apple Search and Siri crawler IP ranges, synced every 12h.' },
  { preset: 'openai-searchbot', label: 'OpenAI SearchBot', desc: 'Official ChatGPT Search indexing ranges, synced every 12h.' },
  { preset: 'perplexitybot', label: 'PerplexityBot', desc: 'Official Perplexity search crawler IP ranges, synced every 12h.' },
];

// These presets have no default kind, so turning one on writes kind: safelist. That lets the real crawler
// (checked by OpenAI's or Perplexity's published ranges) through, even past rules that challenge AI crawlers
// by User-Agent. Left off, they are treated like any other visitor.
const AI_CRAWLERS = [
  { preset: 'openai-gptbot', label: 'GPTBot (OpenAI training)', desc: 'OpenAI crawler that collects pages to train models. On: verified GPTBot is let through. Off: it is treated like any visitor, so "Challenge AI training crawlers" can stop it.' },
  { preset: 'openai-chatgpt-user', label: 'ChatGPT-User (OpenAI assistant)', desc: 'Fetches a page when a person asks ChatGPT about it. On: verified requests are let through.' },
  { preset: 'perplexity-user', label: 'Perplexity-User (assistant)', desc: 'Fetches a page when a person asks Perplexity about it. On: verified requests are let through.' },
];

const THREAT_BLOCKLISTS = [
  { preset: 'spamhaus-drop', label: 'Spamhaus DROP (IPv4)', desc: 'Hijacked and criminal-controlled IPv4 networks, synced every 6h.' },
  { preset: 'spamhaus-dropv6', label: 'Spamhaus DROP (IPv6)', desc: 'Hijacked and criminal-controlled IPv6 networks, synced every 6h.' },
  { preset: 'emergingthreats-compromised', label: 'Emerging Threats Compromised IPs', desc: 'Known compromised hosts from Proofpoint Emerging Threats, synced every 6h.' },
  { preset: 'cins-army', label: 'CINS Army Bad Guys', desc: 'Active scanning and attack sources from CINS Score, synced every 6h.' },
];

const DATACENTER_FEEDS = [
  {
    preset: 'datacenters-ipv4',
    label: 'X4BNet Datacenter IPv4',
    desc: 'Known cloud hosting and non-eyeball datacenter IPv4 ranges, synced every 12h.',
  },
  {
    preset: 'server-ips',
    label: 'Cloud & Server IP Ranges',
    desc: 'Broad cloud provider and hosting server CIDRs (AWS, GCP, Azure, DigitalOcean, etc.), synced every 12h.',
  },
];

/** A datacenter list: one of the built-in presets, or any list of kind datacenter (inline, URL or file). */
const isDatacenterFeed = (f: FeedConfig) => f.kind === 'datacenter' || DATACENTER_FEEDS.some((dc) => dc.preset === f.preset);

export function FeedsPanel({ draft, onChange }: Props) {
  const [modalOpen, { open, close }] = useDisclosure(false);

  const [name, setName] = useState('');
  const [feedType, setFeedType] = useState('inline');
  const [kind, setKind] = useState('blocklist');
  const [format, setFormat] = useState('cidr');
  const [url, setUrl] = useState('');
  const [cidrs, setCidrs] = useState('');
  const [refresh, setRefresh] = useState('1h');

  const feeds = draft.feeds ?? [];
  const customFeeds = feeds
    .map((f, idx) => ({ f, idx }))
    .filter(
      ({ f }) =>
        !VERIFIED_CRAWLERS.some((vc) => vc.preset === f.preset) &&
        !AI_CRAWLERS.some((ac) => ac.preset === f.preset) &&
        !THREAT_BLOCKLISTS.some((tb) => tb.preset === f.preset) &&
        !DATACENTER_FEEDS.some((dc) => dc.preset === f.preset),
    );

  const safelisted = feeds
    .filter((f) => f.kind === 'safelist' || VERIFIED_CRAWLERS.some((vc) => vc.preset === f.preset))
    .map((f) => f.name || f.preset || '');

  const updateFeeds = (fn: (list: FeedConfig[]) => FeedConfig[]) => {
    onChange((c) => {
      c.feeds = fn(c.feeds ?? []);
    });
  };

  const toggleCrawler = (preset: string, enabled: boolean) => {
    updateFeeds((list) => {
      if (enabled) {
        if (list.some((f) => f.preset === preset)) return list;
        return [...list, { name: preset, preset }];
      }
      return list.filter((f) => f.preset !== preset);
    });
  };

  const toggleAICrawler = (preset: string, enabled: boolean) => {
    updateFeeds((list) => {
      if (enabled) {
        if (list.some((f) => f.preset === preset)) return list.map((f) => (f.preset === preset ? { ...f, kind: 'safelist' } : f));
        return [...list, { name: preset, preset, kind: 'safelist' }];
      }
      return list.filter((f) => f.preset !== preset);
    });
  };

  const toggleBlocklist = (preset: string, enabled: boolean) => {
    updateFeeds((list) => {
      if (enabled) {
        if (list.some((f) => f.preset === preset)) return list;
        return [...list, { name: preset, preset, kind: 'blocklist' }];
      }
      return list.filter((f) => f.preset !== preset);
    });
  };

  const setBlocklistKind = (preset: string, nextKind: 'blocklist' | 'challengelist') => {
    updateFeeds((list) => list.map((f) => (f.preset === preset ? { ...f, kind: nextKind } : f)));
  };

  const toggleDatacenter = (preset: string, enabled: boolean) => {
    updateFeeds((list) => {
      if (enabled) {
        if (list.some((f) => f.preset === preset)) return list;
        return [...list, { name: preset, preset, kind: 'datacenter' }];
      }
      return list.filter((f) => f.preset !== preset);
    });
  };

  const addCustomFeed = (e: React.FormEvent) => {
    e.preventDefault();
    const f: FeedConfig = { name: name.trim(), type: feedType, kind };
    if (feedType === 'inline') {
      f.cidrs = cidrs.split(/[\n,]/).map((s) => s.trim()).filter(Boolean);
    } else {
      f.url = url.trim();
      f.format = format;
      if (refresh.trim()) f.refresh_interval = refresh.trim();
    }
    updateFeeds((list) => [...list, f]);
    setName('');
    setUrl('');
    setCidrs('');
    close();
  };

  return (
    <Stack gap="md">
      <Card withBorder padding="md">
        <Stack gap="sm">
          <div>
            <Text fw={600}>Verified crawlers</Text>
            <Text size="xs" c="dimmed">
              Safelists official crawler IP ranges and flags requests claiming their User-Agent from outside those ranges.
            </Text>
          </div>
          <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
            {VERIFIED_CRAWLERS.map((vc) => {
              const active = feeds.some((f) => f.preset === vc.preset);
              return (
                <Paper key={vc.preset} withBorder p="sm" radius="md">
                  <Group justify="space-between" wrap="nowrap" gap="sm">
                    <div>
                      <Text size="sm" fw={600}>
                        {vc.label}
                      </Text>
                      <Text size="xs" c="dimmed">
                        {vc.desc}
                      </Text>
                    </div>
                    <Switch checked={active} onChange={(e) => toggleCrawler(vc.preset, e.currentTarget.checked)} />
                  </Group>
                </Paper>
              );
            })}
          </SimpleGrid>
        </Stack>
      </Card>

      <Card withBorder padding="md">
        <Stack gap="sm">
          <div>
            <Text fw={600}>AI assistants &amp; crawlers</Text>
            <Text size="xs" c="dimmed">
              OpenAI and Perplexity publish the addresses their crawlers use. Turn one on to safelist the real crawler (an impostor using its name from
              other addresses is not safelisted). Each is off by default because you decide whether to let AI companies read your site.
            </Text>
          </div>
          <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
            {AI_CRAWLERS.map((ac) => (
              <Paper key={ac.preset} withBorder p="sm" radius="md">
                <Group justify="space-between" wrap="nowrap" gap="sm">
                  <div>
                    <Text size="sm" fw={600}>
                      {ac.label}
                    </Text>
                    <Text size="xs" c="dimmed">
                      {ac.desc}
                    </Text>
                  </div>
                  <Switch
                    aria-label={ac.label}
                    checked={feeds.some((f) => f.preset === ac.preset)}
                    onChange={(e) => toggleAICrawler(ac.preset, e.currentTarget.checked)}
                  />
                </Group>
              </Paper>
            ))}
          </SimpleGrid>
        </Stack>
      </Card>

      <Card withBorder padding="md">
        <Stack gap="sm">
          <div>
            <Text fw={600}>Community threat blocklists</Text>
            <Text size="xs" c="dimmed">
              Blocks or challenges known botnet, hijacked, and active attack networks using built-in public lists.
            </Text>
          </div>
          <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
            {THREAT_BLOCKLISTS.map((tb) => {
              const entry = feeds.find((f) => f.preset === tb.preset);
              const modeValue = entry?.kind === 'challengelist' ? 'challengelist' : 'blocklist';
              return (
                <Paper key={tb.preset} withBorder p="sm" radius="md">
                  <Stack gap="xs">
                    <Group justify="space-between" wrap="nowrap" gap="sm">
                      <div>
                        <Text size="sm" fw={600}>
                          {tb.label}
                        </Text>
                        <Text size="xs" c="dimmed">
                          {tb.desc}
                        </Text>
                      </div>
                      <Switch checked={Boolean(entry)} onChange={(e) => toggleBlocklist(tb.preset, e.currentTarget.checked)} />
                    </Group>
                    {entry && (
                      <SegmentedControl
                        size="xs"
                        fullWidth
                        value={modeValue}
                        onChange={(v) => setBlocklistKind(tb.preset, v === 'challengelist' ? 'challengelist' : 'blocklist')}
                        data={[
                          { value: 'blocklist', label: 'Block (403)' },
                          { value: 'challengelist', label: 'Challenge (PoW)' },
                        ]}
                      />
                    )}
                  </Stack>
                </Paper>
              );
            })}
          </SimpleGrid>
        </Stack>
      </Card>

      <Card withBorder padding="md">
        <Stack gap="sm">
          <div>
            <Text fw={600}>Datacenter &amp; cloud networks</Text>
            <Text size="xs" c="dimmed">
              Tags cloud/hosting IPs for visibility on the Protection Monitor and policy rules, or sends them straight to Proof-of-Work. Verified crawlers in safelists still pass.
            </Text>
          </div>
          <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
            {DATACENTER_FEEDS.map((dc) => {
              const entry = feeds.find((f) => f.preset === dc.preset);
              return (
                <Paper key={dc.preset} withBorder p="sm" radius="md">
                  <Group justify="space-between" wrap="nowrap" gap="sm">
                    <div>
                      <Text size="sm" fw={600}>
                        {dc.label}
                      </Text>
                      <Text size="xs" c="dimmed">
                        {dc.desc}
                      </Text>
                    </div>
                    <Switch checked={Boolean(entry)} onChange={(e) => toggleDatacenter(dc.preset, e.currentTarget.checked)} />
                  </Group>
                </Paper>
              );
            })}
          </SimpleGrid>
          {feeds.some(isDatacenterFeed) && <DatacenterAction draft={draft} onChange={onChange} safelisted={safelisted} />}
        </Stack>
      </Card>

      <Card withBorder padding="md">
        <Group justify="space-between" align="flex-start" mb="sm" wrap="wrap">
          <div>
            <Text fw={600}>Custom IP lists</Text>
            <Text size="xs" c="dimmed">
              Inline CIDR ranges, local files, or remote HTTPS lists that allow, score, or block matching IPs.
            </Text>
          </div>
          <Button size="xs" leftSection={<IconPlus size={14} />} onClick={open}>
            Add list
          </Button>
        </Group>
        {customFeeds.length === 0 ? (
          <Text size="sm" c="dimmed">
            No custom IP lists configured.
          </Text>
        ) : (
          <Table.ScrollContainer minWidth={680}>
            <Table striped highlightOnHover verticalSpacing="xs">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Name</Table.Th>
                  <Table.Th>Source type</Table.Th>
                  <Table.Th>Action</Table.Th>
                  <Table.Th>Source</Table.Th>
                  <Table.Th w={60}>Remove</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {customFeeds.map(({ f, idx }) => {
                  const isServerOnlyFile = f.type === 'file' || Boolean(f.path);
                  return (
                    <Table.Tr key={`${f.name || f.preset || 'feed'}-${idx}`}>
                      <Table.Td>
                        <Code>{f.name || f.preset || '(unnamed)'}</Code>
                      </Table.Td>
                      <Table.Td>
                        <Group gap={4} wrap="nowrap">
                          <Badge size="xs" variant="light">
                            {f.preset ? `preset:${f.preset}` : f.type}
                          </Badge>
                          {isServerOnlyFile && (
                            <Badge size="xs" variant="outline" color="gray">
                              server only
                            </Badge>
                          )}
                        </Group>
                      </Table.Td>
                      <Table.Td>
                        <Badge size="xs" color={f.kind === 'safelist' ? 'teal' : f.kind === 'blocklist' ? 'red' : 'orange'} variant="outline">
                          {f.kind || 'default'}
                        </Badge>
                      </Table.Td>
                      <Table.Td>
                        <Text size="xs" ff="monospace" truncate="end" maw={320}>
                          {f.url || f.path || (f.cidrs ? `${f.cidrs.length} CIDR(s)` : f.preset)}
                        </Text>
                      </Table.Td>
                      <Table.Td>
                        <Tooltip
                          label={isServerOnlyFile ? 'Change local file lists in aegis.yaml on the server' : 'Remove list'}
                          withArrow
                        >
                          <span>
                            <ActionIcon
                              aria-label="Remove list"
                              size="sm"
                              variant="subtle"
                              color="red"
                              disabled={isServerOnlyFile}
                              onClick={() => updateFeeds((l) => l.filter((_, i) => i !== idx))}
                            >
                              <IconTrash size={14} />
                            </ActionIcon>
                          </span>
                        </Tooltip>
                      </Table.Td>
                    </Table.Tr>
                  );
                })}
              </Table.Tbody>
            </Table>
          </Table.ScrollContainer>
        )}
      </Card>

      <Modal opened={modalOpen} onClose={close} title="Add custom IP list" size="md">
        <form onSubmit={addCustomFeed}>
          <Stack gap="sm">
            <TextInput
              label={<FieldLabel label="Name" tip="Identifier used in signal tags (feed:<name>) and logs." />}
              placeholder="office-allowlist"
              value={name}
              onChange={(e) => setName(e.currentTarget.value)}
              required
            />
            <SimpleGrid cols={2}>
              <Select
                label={<FieldLabel label="Source" tip="Where Aegis loads the IP ranges from. Local file lists must be added in aegis.yaml on the server." />}
                data={[
                  { value: 'inline', label: 'Inline CIDRs' },
                  { value: 'http', label: 'Remote HTTPS URL' },
                ]}
                value={feedType}
                allowDeselect={false}
                onChange={(v) => v && setFeedType(v)}
              />
              <Select
                label={<FieldLabel label="Action" tip="How matching IPs affect request scoring." />}
                data={[
                  { value: 'blocklist', label: 'Blocklist (deny)' },
                  { value: 'challengelist', label: 'Challenge list (+40)' },
                  { value: 'datacenter', label: 'Datacenter (+15)' },
                  { value: 'safelist', label: 'Safelist (allow)' },
                ]}
                value={kind}
                allowDeselect={false}
                onChange={(v) => v && setKind(v)}
              />
            </SimpleGrid>
            {feedType === 'inline' && (
              <Textarea
                label={<FieldLabel label="CIDR ranges" tip="Enter one CIDR per line or separate with commas." />}
                placeholder={'203.0.113.0/24\n198.51.100.10/32'}
                minRows={4}
                styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)' } }}
                value={cidrs}
                onChange={(e) => setCidrs(e.currentTarget.value)}
                required
              />
            )}
            {feedType === 'http' && (
              <>
                <TextInput
                  label={<FieldLabel label="HTTPS URL" tip="Remote list URL fetched on startup and at the refresh interval." />}
                  placeholder="https://example.com/blocklist.txt"
                  value={url}
                  onChange={(e) => setUrl(e.currentTarget.value)}
                  required
                />
                <SimpleGrid cols={2}>
                  <Select
                    label={<FieldLabel label="Format" tip="Plain line-delimited CIDRs or JSON prefix list." />}
                    data={['cidr', 'json']}
                    value={format}
                    allowDeselect={false}
                    onChange={(v) => v && setFormat(v)}
                  />
                  <TextInput
                    label={<FieldLabel label="Refresh interval" tip="How often to re-fetch the URL, such as 1h or 12h." />}
                    placeholder="1h"
                    value={refresh}
                    onChange={(e) => setRefresh(e.currentTarget.value)}
                  />
                </SimpleGrid>
              </>
            )}
            <Text size="xs" c="dimmed">
              Local file lists are server-only and must be configured in <Code>aegis.yaml</Code> on the server.
            </Text>
            <Group justify="flex-end" mt="sm">
              <Button variant="default" onClick={close}>
                Cancel
              </Button>
              <Button type="submit">Add list</Button>
            </Group>
          </Stack>
        </form>
      </Modal>
    </Stack>
  );
}
