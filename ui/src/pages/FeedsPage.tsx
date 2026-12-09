import { useEffect, useState } from 'react';
import {
  ActionIcon,
  Badge,
  Button,
  Card,
  Code,
  Group,
  Modal,
  Select,
  SimpleGrid,
  Stack,
  Switch,
  Table,
  Text,
  Textarea,
  TextInput,
  Title,
} from '@mantine/core';
import { useDisclosure } from '@mantine/hooks';
import { IconCheck, IconDeviceFloppy, IconPlus, IconTrash } from '@tabler/icons-react';
import { AegisConfig, FeedConfig } from '../api/configTypes';

interface Props {
  cfg: AegisConfig | null;
  canApply: boolean;
  saving: boolean;
  onSave: (next: AegisConfig) => Promise<void>;
  onValidate: (next: AegisConfig) => Promise<void>;
}

const VERIFIED_CRAWLERS = [
  { preset: 'googlebot', label: 'Googlebot', desc: 'Official Google search crawler IP ranges (safelist, 12h sync)' },
  { preset: 'bingbot', label: 'Bingbot', desc: 'Official Microsoft Bing crawler IP ranges (safelist, 12h sync)' },
  { preset: 'applebot', label: 'Applebot', desc: 'Official Apple search/Siri crawler IP ranges (safelist, 12h sync)' },
  { preset: 'openai-searchbot', label: 'OpenAI SearchBot', desc: 'Official ChatGPT Search indexing ranges (safelist, 12h sync)' },
];

export function FeedsPage({ cfg, canApply, saving, onSave, onValidate }: Props) {
  const [draft, setDraft] = useState<AegisConfig | null>(cfg);
  const [modalOpen, { open, close }] = useDisclosure(false);

  const [name, setName] = useState('');
  const [feedType, setFeedType] = useState('inline');
  const [kind, setKind] = useState('blocklist');
  const [format, setFormat] = useState('cidr');
  const [url, setUrl] = useState('');
  const [path, setPath] = useState('');
  const [cidrs, setCidrs] = useState('');
  const [refresh, setRefresh] = useState('1h');

  useEffect(() => {
    if (cfg) setDraft(structuredClone(cfg));
  }, [cfg]);

  if (!draft) return <Text c="dimmed">Loading feeds...</Text>;

  const feeds = draft.feeds ?? [];
  const customFeeds = feeds
    .map((f, idx) => ({ f, idx }))
    .filter(({ f }) => !VERIFIED_CRAWLERS.some((vc) => vc.preset === f.preset));

  const updateFeeds = (fn: (list: FeedConfig[]) => FeedConfig[]) => {
    const next = structuredClone(draft);
    next.feeds = fn(next.feeds ?? []);
    setDraft(next);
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

  const addCustomFeed = (e: React.FormEvent) => {
    e.preventDefault();
    const f: FeedConfig = { name: name.trim(), type: feedType, kind };
    if (feedType === 'inline') {
      f.cidrs = cidrs.split(/[\n,]/).map((s) => s.trim()).filter(Boolean);
    } else if (feedType === 'http') {
      f.url = url.trim();
      f.format = format;
      if (refresh.trim()) f.refresh_interval = refresh.trim();
    } else {
      f.path = path.trim();
      f.format = format;
    }
    updateFeeds((list) => [...list, f]);
    setName('');
    setUrl('');
    setPath('');
    setCidrs('');
    close();
  };

  return (
    <Stack gap="md">
      <Group justify="space-between" align="center" wrap="wrap">
        <div>
          <Title order={2}>Threat Feeds &amp; Verified Crawlers</Title>
          <Text size="sm" c="dimmed">
            Toggle built-in verified search-crawler safelists and manage custom IP/CIDR or JSON threat lists
          </Text>
        </div>
        <Group gap="xs">
          <Button variant="light" size="sm" loading={saving} leftSection={<IconCheck size={16} />} onClick={() => onValidate(draft)}>
            Validate
          </Button>
          <Button size="sm" color="teal" loading={saving} disabled={!canApply} leftSection={<IconDeviceFloppy size={16} />} onClick={() => onSave(draft)}>
            Save &amp; Apply
          </Button>
        </Group>
      </Group>

      <Card withBorder padding="md">
        <Text fw={600} mb="sm">Verified Crawler Safelist Presets</Text>
        <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
          {VERIFIED_CRAWLERS.map((vc) => {
            const active = feeds.some((f) => f.preset === vc.preset);
            return (
              <Card key={vc.preset} withBorder padding="sm" radius="sm">
                <Group justify="space-between" wrap="nowrap">
                  <div>
                    <Text size="sm" fw={600}>{vc.label}</Text>
                    <Text size="xs" c="dimmed">{vc.desc}</Text>
                  </div>
                  <Switch checked={active} onChange={(e) => toggleCrawler(vc.preset, e.currentTarget.checked)} />
                </Group>
              </Card>
            );
          })}
        </SimpleGrid>
      </Card>

      <Card withBorder padding="md">
        <Group justify="space-between" mb="sm">
          <Text fw={600}>Custom IP / CIDR / JSON Feeds</Text>
          <Button size="xs" leftSection={<IconPlus size={14} />} onClick={open}>
            Add Feed
          </Button>
        </Group>
        {customFeeds.length === 0 ? (
          <Text size="sm" c="dimmed">No custom feeds configured yet.</Text>
        ) : (
          <Table.ScrollContainer minWidth={680}>
            <Table striped highlightOnHover verticalSpacing="xs">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Name</Table.Th>
                  <Table.Th>Type</Table.Th>
                  <Table.Th>Kind</Table.Th>
                  <Table.Th>Source</Table.Th>
                  <Table.Th w={60}>Remove</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {customFeeds.map(({ f, idx }) => (
                  <Table.Tr key={`${f.name || f.preset || 'feed'}-${idx}`}>
                    <Table.Td><Code>{f.name || f.preset || '(unnamed)'}</Code></Table.Td>
                    <Table.Td><Badge size="xs" variant="light">{f.preset ? `preset:${f.preset}` : f.type}</Badge></Table.Td>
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
                      <ActionIcon size="sm" variant="subtle" color="red" onClick={() => updateFeeds((l) => l.filter((_, i) => i !== idx))}>
                        <IconTrash size={14} />
                      </ActionIcon>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Table.ScrollContainer>
        )}
      </Card>

      <Modal opened={modalOpen} onClose={close} title="Add Custom Threat Feed" size="md">
        <form onSubmit={addCustomFeed}>
          <Stack gap="sm">
            <TextInput label="Feed Name" placeholder="office-allowlist" value={name} onChange={(e) => setName(e.currentTarget.value)} required />
            <SimpleGrid cols={2}>
              <Select
                label="Source Type"
                data={[
                  { value: 'inline', label: 'Inline CIDRs' },
                  { value: 'http', label: 'Remote HTTPS URL' },
                  { value: 'file', label: 'Local File Path' },
                ]}
                value={feedType}
                onChange={(v) => v && setFeedType(v)}
              />
              <Select
                label="Feed Action Kind"
                data={[
                  { value: 'blocklist', label: 'Blocklist (Deny)' },
                  { value: 'challengelist', label: 'Challenge List (+40)' },
                  { value: 'datacenter', label: 'Datacenter (+15)' },
                  { value: 'safelist', label: 'Safelist (Allow)' },
                ]}
                value={kind}
                onChange={(v) => v && setKind(v)}
              />
            </SimpleGrid>
            {feedType === 'inline' && (
              <Textarea
                label="CIDR Ranges (one per line or comma-separated)"
                placeholder={'203.0.113.0/24\n198.51.100.10/32'}
                minRows={4}
                value={cidrs}
                onChange={(e) => setCidrs(e.currentTarget.value)}
                required
              />
            )}
            {feedType === 'http' && (
              <>
                <TextInput label="HTTPS Feed URL" placeholder="https://example.com/blocklist.txt" value={url} onChange={(e) => setUrl(e.currentTarget.value)} required />
                <SimpleGrid cols={2}>
                  <Select label="Format" data={['cidr', 'json']} value={format} onChange={(v) => v && setFormat(v)} />
                  <TextInput label="Refresh Interval" placeholder="1h" value={refresh} onChange={(e) => setRefresh(e.currentTarget.value)} />
                </SimpleGrid>
              </>
            )}
            {feedType === 'file' && (
              <>
                <TextInput label="Local File Path" placeholder="/etc/aegis/blocklist.txt" value={path} onChange={(e) => setPath(e.currentTarget.value)} required />
                <Select label="Format" data={['cidr', 'json']} value={format} onChange={(v) => v && setFormat(v)} />
              </>
            )}
            <Group justify="flex-end" mt="sm">
              <Button variant="default" onClick={close}>Cancel</Button>
              <Button type="submit">Add Feed</Button>
            </Group>
          </Stack>
        </form>
      </Modal>
    </Stack>
  );
}
