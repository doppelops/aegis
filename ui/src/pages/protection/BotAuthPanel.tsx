import { useState } from 'react';
import {
  ActionIcon,
  Alert,
  Anchor,
  Badge,
  Button,
  Code,
  Group,
  Modal,
  Select,
  SimpleGrid,
  Stack,
  Switch,
  Table,
  Text,
  TextInput,
  Tooltip,
} from '@mantine/core';
import { useDisclosure } from '@mantine/hooks';
import { IconEdit, IconLock, IconPlus, IconTrash } from '@tabler/icons-react';
import { AegisConfig, WebBotAuthConfig, WebBotAuthDirectoryConfig } from '../../api/configTypes';
import { FieldLabel } from '../../components/FieldLabel';
import { EmptyState, KeyValueList, SectionCard, SettingRow, StatusBadge } from '../../components/ui';
import { PoppyCard } from './PoppyCard';

interface Props {
  draft: AegisConfig;
  onChange: (updater: (c: AegisConfig) => void) => void;
}

export const defaultWebBotAuth = (): WebBotAuthConfig => ({
  enabled: false,
  max_clock_skew: '1m',
  max_signature_age: '10m',
  directories: [],
});

const DIRECTORY_PRESETS: { name: string; label: string; url: string; desc: string }[] = [
  {
    name: 'openai-chatgpt-agent',
    label: 'OpenAI ChatGPT Agent',
    url: 'https://chatgpt.com/.well-known/http-message-signatures-directory',
    desc: 'Verifies requests cryptographically signed by ChatGPT Agent.',
  },
];

export function BotAuthPanel({ draft, onChange }: Props) {
  const [modalOpen, { open, close }] = useDisclosure(false);
  const [editIdx, setEditIdx] = useState<number | null>(null);

  const [dName, setDName] = useState('');
  const [dSource, setDSource] = useState<'url' | 'file'>('url');
  const [dURL, setDURL] = useState('');
  const [dPath, setDPath] = useState('');
  const [dAgent, setDAgent] = useState('');
  const [dAction, setDAction] = useState('allow');
  const [dRefresh, setDRefresh] = useState('1h');
  const [dInsecure, setDInsecure] = useState(false);
  const [modalErr, setModalErr] = useState<string | null>(null);

  const wba: WebBotAuthConfig = draft.web_bot_auth ?? defaultWebBotAuth();
  const dirs = wba.directories ?? [];

  const updateWba = (fn: (w: WebBotAuthConfig) => void) => {
    onChange((c) => {
      if (!c.web_bot_auth) c.web_bot_auth = defaultWebBotAuth();
      if (!c.web_bot_auth.directories) c.web_bot_auth.directories = [];
      fn(c.web_bot_auth);
    });
  };

  const addPreset = (preset: (typeof DIRECTORY_PRESETS)[number]) => {
    updateWba((w) => {
      w.directories = [...(w.directories ?? []), { name: preset.name, url: preset.url, action: 'allow', refresh_interval: '1h' }];
    });
  };

  const openAdd = () => {
    setEditIdx(null);
    setDName(`bot-dir-${dirs.length + 1}`);
    setDSource('url');
    setDURL('');
    setDPath('');
    setDAgent('');
    setDAction('allow');
    setDRefresh('1h');
    setDInsecure(false);
    setModalErr(null);
    open();
  };

  const openEdit = (idx: number) => {
    const d = dirs[idx];
    setEditIdx(idx);
    setDName(d.name);
    if (d.path) {
      setDSource('file');
      setDPath(d.path);
      setDURL('');
      setDRefresh('1h');
      setDInsecure(false);
    } else {
      setDSource('url');
      setDURL(d.url ?? '');
      setDPath('');
      setDRefresh(d.refresh_interval && d.refresh_interval !== '0s' ? d.refresh_interval : '1h');
      setDInsecure(Boolean(d.allow_insecure_http));
    }
    setDAgent(d.agent ?? '');
    setDAction(d.action || 'allow');
    setModalErr(null);
    open();
  };

  const saveDirectory = (e: React.FormEvent) => {
    e.preventDefault();
    const name = dName.trim();
    const sourceVal = dSource === 'url' ? dURL.trim() : dPath.trim();
    if (!name || !sourceVal) {
      setModalErr(`Name and ${dSource === 'url' ? 'URL' : 'file path'} are required.`);
      return;
    }
    const entry: WebBotAuthDirectoryConfig = { name, action: dAction };
    if (dAgent.trim()) entry.agent = dAgent.trim();
    if (dSource === 'url') {
      entry.url = sourceVal;
      if (dRefresh.trim()) entry.refresh_interval = dRefresh.trim();
      if (dInsecure) entry.allow_insecure_http = true;
    } else {
      entry.path = sourceVal;
    }
    updateWba((w) => {
      if (!w.directories) w.directories = [];
      if (editIdx === null) w.directories.push(entry);
      else w.directories[editIdx] = entry;
    });
    close();
  };

  return (
    <div className="aegis-page">
      <SectionCard
        title="Bot signature verification (Web Bot Auth)"
        description="Checks cryptographic request signatures against synced public key directories so you can verify real bots regardless of IP."
        rightSection={
          <Switch
            checked={wba.enabled}
            onChange={(e) => {
              const checked = e.currentTarget.checked;
              updateWba((w) => {
                w.enabled = checked;
              });
            }}
            label={wba.enabled ? 'On' : 'Off'}
          />
        }
      >
        <Stack gap="md">
          {wba.enabled && dirs.length === 0 && (
            <Alert color="yellow" variant="light">
              Verification is on, but no key directories are added yet. Add a directory below to verify signed bots.
            </Alert>
          )}
          <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="md">
            <TextInput
              label={<FieldLabel label="Max clock skew" tip="Allowed clock difference on signature timestamps (0s to 5m)." />}
              placeholder="1m"
              value={wba.max_clock_skew ?? ''}
              onChange={(e) => {
                const v = e.currentTarget.value;
                updateWba((w) => {
                  w.max_clock_skew = v;
                });
              }}
            />
            <TextInput
              label={<FieldLabel label="Max signature age" tip="Maximum time between signature creation and expiry (10s to 1h)." />}
              placeholder="10m"
              value={wba.max_signature_age ?? ''}
              onChange={(e) => {
                const v = e.currentTarget.value;
                updateWba((w) => {
                  w.max_signature_age = v;
                });
              }}
            />
          </SimpleGrid>

          <div className="aegis-setting-list">
            <SettingRow
              label="Let verified signed agents skip datacenter challenges"
              description="Skips the Datacenter Proof-of-Work challenge for agents verified against a trusted directory below. Unsigned, invalid, and unknown bots are still challenged."
              control={
                <Switch
                  data-testid="wba-skip-datacenter"
                  aria-label="Let verified signed agents skip datacenter challenges"
                  checked={Boolean(wba.skip_datacenter_challenge)}
                  onChange={(e) => {
                    const checked = e.currentTarget.checked;
                    updateWba((w) => {
                      if (checked) w.skip_datacenter_challenge = true;
                      else delete w.skip_datacenter_challenge;
                    });
                  }}
                />
              }
            />
          </div>

          <Stack gap={6} data-testid="wba-states">
            <Text size="xs" fw={600} c="dimmed">
              Signature verification results
            </Text>
            <KeyValueList
              items={[
                { label: 'verified', value: 'Valid signature from a trusted directory below. Can bypass challenges when set to Allow.' },
                { label: 'invalid', value: 'Malformed signature, wrong target host, or failed check (possible spoofing). Tagged for rules.' },
                { label: 'expired', value: 'Valid signature that is past its expiry window. Tagged for rules.' },
                { label: 'unknown', value: 'Signed by a directory not listed below. Tagged for rules.' },
              ]}
            />
          </Stack>
        </Stack>
      </SectionCard>

      <SectionCard
        title="Trusted key directories"
        description="Public key directories synced in the background. Verified bots can be allowed automatically or tagged for custom rules."
        rightSection={
          <Group gap="xs">
            {DIRECTORY_PRESETS.map((pr) => {
              const present = dirs.some((d) => d.url === pr.url);
              return (
                <Tooltip key={pr.name} label={present ? 'Already added' : pr.desc} withArrow>
                  <Button size="xs" variant="default" disabled={present} leftSection={<IconPlus size={14} />} onClick={() => addPreset(pr)}>
                    {pr.label}
                  </Button>
                </Tooltip>
              );
            })}
            <Button size="xs" leftSection={<IconPlus size={14} />} onClick={openAdd}>
              Add directory
            </Button>
          </Group>
        }
        flush
      >
        <div className="aegis-subsection-header">
          <Text size="xs" c="dimmed">
            Signed bots publish keys at <Code>https://&lt;bot-domain&gt;/.well-known/http-message-signatures-directory</Code>. Find participating bots
            in Cloudflare Radar&apos;s{' '}
            <Anchor href="https://radar.cloudflare.com/bots/directory" target="_blank" rel="noopener noreferrer" size="xs">
              verified bots directory
            </Anchor>
            .
          </Text>
        </div>

        {dirs.length === 0 ? (
          <EmptyState
            title="No key directories configured"
            description="Add a preset above or enter a bot operator's HTTPS directory URL."
          />
        ) : (
          <div className="aegis-table-wrap">
            <Table highlightOnHover>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Name</Table.Th>
                  <Table.Th>Directory source</Table.Th>
                  <Table.Th>Expected agent</Table.Th>
                  <Table.Th>When verified</Table.Th>
                  <Table.Th>Sync</Table.Th>
                  <Table.Th w={90}>Actions</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {dirs.map((d, idx) => {
                  const isServerOnlyFile = Boolean(d.path);
                  return (
                    <Table.Tr key={`${d.name}-${idx}`}>
                      <Table.Td>
                        <Code>{d.name}</Code>
                      </Table.Td>
                      <Table.Td>
                        <Group gap={6} wrap="nowrap">
                          <Text size="xs" ff="monospace" truncate="end" maw={260}>
                            {d.url || d.path}
                          </Text>
                          {isServerOnlyFile && (
                            <Badge size="xs" variant="default">
                              server-only
                            </Badge>
                          )}
                        </Group>
                      </Table.Td>
                      <Table.Td>
                        <Text size="xs" ff="monospace" truncate="end" maw={220}>
                          {d.agent || (d.url ? 'Directory URL' : 'Any')}
                        </Text>
                      </Table.Td>
                      <Table.Td>
                        <StatusBadge size="xs" tone={(d.action || 'allow') === 'allow' ? 'allow' : 'tag'}>
                          {(d.action || 'allow') === 'allow' ? 'Always allow' : 'Tag only'}
                        </StatusBadge>
                      </Table.Td>
                      <Table.Td>
                        <Text size="xs" ff="monospace" c="dimmed">
                          {d.url ? (d.refresh_interval && d.refresh_interval !== '0s' ? d.refresh_interval : '1h') : 'file'}
                        </Text>
                      </Table.Td>
                      <Table.Td>
                        <Group gap={2} wrap="nowrap">
                          <Tooltip label="Edit directory" withArrow>
                            <ActionIcon aria-label="Edit directory" size="sm" variant="subtle" onClick={() => openEdit(idx)}>
                              <IconEdit size={14} />
                            </ActionIcon>
                          </Tooltip>
                          <Tooltip
                            label={isServerOnlyFile ? 'Remove local key files in aegis.yaml on the server' : 'Delete directory'}
                            withArrow
                          >
                            <span>
                              <ActionIcon
                                aria-label="Delete directory"
                                size="sm"
                                variant="subtle"
                                color="red"
                                disabled={isServerOnlyFile}
                                onClick={() =>
                                  updateWba((w) => {
                                    w.directories?.splice(idx, 1);
                                  })
                                }
                              >
                                <IconTrash size={14} />
                              </ActionIcon>
                            </span>
                          </Tooltip>
                        </Group>
                      </Table.Td>
                    </Table.Tr>
                  );
                })}
              </Table.Tbody>
            </Table>
          </div>
        )}
      </SectionCard>

      <Modal opened={modalOpen} onClose={close} title={editIdx === null ? 'Add key directory' : 'Edit key directory'} size="md">
        <form onSubmit={saveDirectory}>
          <Stack gap="sm">
            {modalErr && (
              <Alert color="red" variant="light">
                {modalErr}
              </Alert>
            )}
            <TextInput
              label={<FieldLabel label="Name" tip="Identifier shown in logs and policy rules." />}
              placeholder="chatgpt-agent"
              value={dName}
              onChange={(e) => setDName(e.currentTarget.value)}
              required
            />
            {dSource === 'url' ? (
              <>
                <TextInput
                  label={<FieldLabel label="Directory URL" tip="HTTPS URL serving the bot's public key set." />}
                  placeholder="https://bot.example.com/.well-known/http-message-signatures-directory"
                  value={dURL}
                  onChange={(e) => setDURL(e.currentTarget.value)}
                  required
                />
                <SimpleGrid cols={2}>
                  <TextInput
                    label={<FieldLabel label="Sync interval" tip="How often to refresh keys (1m to 24h)." />}
                    placeholder="1h"
                    value={dRefresh}
                    onChange={(e) => setDRefresh(e.currentTarget.value)}
                  />
                  <Select
                    label={<FieldLabel label="When verified" tip="Always allow bypasses challenges. Tag only lets custom rules decide." />}
                    data={[
                      { value: 'allow', label: 'Always allow' },
                      { value: 'tag', label: 'Tag only' },
                    ]}
                    value={dAction}
                    allowDeselect={false}
                    onChange={(v) => v && setDAction(v)}
                  />
                </SimpleGrid>
                <Switch
                  label={<FieldLabel label="Allow plaintext HTTP" tip="Allow http:// URLs for local testing only." />}
                  checked={dInsecure}
                  onChange={(e) => setDInsecure(e.currentTarget.checked)}
                />
                <Text size="xs" c="dimmed">
                  Local key files are server-only and must be added in <Code>aegis.yaml</Code> on the server.
                </Text>
              </>
            ) : (
              <>
                <TextInput
                  label={<FieldLabel label="Key file path" tip="Path to a local JSON Web Key Set file." />}
                  description="Change in aegis.yaml on the server."
                  value={dPath}
                  disabled
                  rightSection={<IconLock size={14} />}
                />
                <Select
                  label={<FieldLabel label="When verified" tip="Always allow bypasses challenges. Tag only lets custom rules decide." />}
                  data={[
                    { value: 'allow', label: 'Always allow' },
                    { value: 'tag', label: 'Tag only' },
                  ]}
                  value={dAction}
                  allowDeselect={false}
                  onChange={(v) => v && setDAction(v)}
                />
              </>
            )}
            <TextInput
              label={
                <FieldLabel
                  label="Expected Signature-Agent"
                  tip={
                    dSource === 'url'
                      ? 'Optional agent origin or URL to require. Defaults to the directory URL when left blank.'
                      : 'Optional HTTPS origin or URL to require. Leave blank to accept any.'
                  }
                />
              }
              placeholder="https://bot.example.com"
              value={dAgent}
              onChange={(e) => setDAgent(e.currentTarget.value)}
            />
            <Group justify="flex-end" mt="sm">
              <Button variant="default" onClick={close}>
                Cancel
              </Button>
              <Button type="submit">Save directory</Button>
            </Group>
          </Stack>
        </form>
      </Modal>
      <PoppyCard draft={draft} onChange={onChange} />
    </div>
  );
}
