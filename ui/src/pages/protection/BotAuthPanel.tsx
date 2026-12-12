import { useState } from 'react';
import {
  ActionIcon,
  Alert,
  Anchor,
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
  TextInput,
  Tooltip,
} from '@mantine/core';
import { useDisclosure } from '@mantine/hooks';
import { IconEdit, IconLock, IconPlus, IconTrash } from '@tabler/icons-react';
import { AegisConfig, WebBotAuthConfig, WebBotAuthDirectoryConfig } from '../../api/configTypes';
import { FieldLabel } from '../../components/FieldLabel';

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

// Starter directories: one click adds a known bot operator's published key directory.
const DIRECTORY_PRESETS: { name: string; label: string; url: string; desc: string }[] = [
  {
    name: 'openai-chatgpt-agent',
    label: 'OpenAI ChatGPT Agent',
    url: 'https://chatgpt.com/.well-known/http-message-signatures-directory',
    desc: 'Requests that ChatGPT Agent signs, so they are recognised as verified.',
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
    const entry: WebBotAuthDirectoryConfig = {
      name,
      action: dAction,
    };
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
    <Stack gap="md">
      <Card withBorder padding="md">
        <Stack gap="md">
          <Group justify="space-between" align="center" wrap="wrap" gap="sm">
            <div>
              <Text fw={600}>Web Bot Auth (RFC 9421)</Text>
              <Text size="xs" c="dimmed">
                Verifies Ed25519 HTTP message signatures against pre-synced key directories without making requests on the hot path.
              </Text>
            </div>
            <Switch
              size="md"
              checked={wba.enabled}
              onChange={(e) => {
                const checked = e.currentTarget.checked;
                updateWba((w) => {
                  w.enabled = checked;
                });
              }}
              label={wba.enabled ? 'Enabled' : 'Disabled'}
            />
          </Group>
          {wba.enabled && dirs.length === 0 && (
            <Alert color="yellow" variant="light">
              Verification is enabled, but no key directories are configured yet. Add a directory below to match signed bots.
            </Alert>
          )}
          <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="md">
            <TextInput
              label={<FieldLabel label="Max clock skew" tip="Allowed drift on signature created and expires timestamps (0s to 5m)." />}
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
              label={<FieldLabel label="Max signature age" tip="Maximum allowed expires minus created window (10s to 1h)." />}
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
          <Switch
            data-testid="wba-skip-datacenter"
            aria-label="Let verified signed agents skip datacenter challenges"
            label="Let verified signed agents skip datacenter challenges"
            description="Verified agents from a trusted directory (for example ChatGPT Agent, which runs in the cloud) are not sent to the proof of work by the Datacenter action. Off by default; unsigned, invalid and unknown visitors are still challenged."
            checked={Boolean(wba.skip_datacenter_challenge)}
            onChange={(e) => {
              const checked = e.currentTarget.checked;
              updateWba((w) => {
                if (checked) w.skip_datacenter_challenge = true;
                else delete w.skip_datacenter_challenge;
              });
            }}
          />
          <Stack gap={4} data-testid="wba-states">
            <Text size="xs" fw={600}>
              What a signed request can turn out to be
            </Text>
            <Text size="xs" c="dimmed">
              <b>verified</b>: a trusted directory&apos;s key signed it, for your site, in time. <b>invalid</b>: it names a trusted directory (or
              another host of yours) but is malformed, made for another site, or the signature does not check out, which can be spoofing.{' '}
              <b>expired</b>: a genuine signature, but past its validity window (or its key&apos;s). <b>unknown</b>: well formed, but signed by a
              directory you have not added. Only <i>verified</i> lets a bot through; the others add a label you can act on in Profiles &amp; rules
              (<i>Bot signature</i> in the rule builder). Nothing is blocked or scored for them unless you add a rule.
            </Text>
          </Stack>
        </Stack>
      </Card>

      <Card withBorder padding="md">
        <Group justify="space-between" align="flex-start" mb="sm" wrap="wrap">
          <div>
            <Text fw={600}>Trusted key directories</Text>
            <Text size="xs" c="dimmed">
              Verified requests receive <Code>web_bot_auth:verified</Code> and <Code>web_bot_auth:&lt;name&gt;</Code> tags.
            </Text>
          </div>
          <Button size="xs" leftSection={<IconPlus size={14} />} onClick={openAdd}>
            Add directory
          </Button>
        </Group>
        <Alert color="blue" variant="light" mb="sm">
          <Text size="xs">
            A signed bot publishes its public keys at <Code>https://&lt;bot-domain&gt;/.well-known/http-message-signatures-directory</Code>.
            Add that address here and Aegis can tell the real bot from someone copying its name. To find bots that sign their requests, see
            Cloudflare Radar's{' '}
            <Anchor href="https://radar.cloudflare.com/bots/directory" target="_blank" rel="noopener noreferrer" size="xs">
              verified bots directory
            </Anchor>
            .
          </Text>
        </Alert>
        <Group gap="xs" mb="sm" wrap="wrap">
          {DIRECTORY_PRESETS.map((pr) => {
            const present = dirs.some((d) => d.url === pr.url);
            return (
              <Tooltip key={pr.name} label={present ? 'Already added' : pr.desc} withArrow>
                <Button size="xs" variant="light" disabled={present} leftSection={<IconPlus size={14} />} onClick={() => addPreset(pr)}>
                  {pr.label}
                </Button>
              </Tooltip>
            );
          })}
        </Group>
        {dirs.length === 0 ? (
          <Text size="sm" c="dimmed">
            No key directories configured.
          </Text>
        ) : (
          <Table.ScrollContainer minWidth={720}>
            <Table striped highlightOnHover verticalSpacing="xs">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Name</Table.Th>
                  <Table.Th>Source</Table.Th>
                  <Table.Th>Signature-Agent</Table.Th>
                  <Table.Th>Action</Table.Th>
                  <Table.Th>Refresh</Table.Th>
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
                            <Badge size="xs" variant="outline" color="gray">
                              server only
                            </Badge>
                          )}
                        </Group>
                      </Table.Td>
                      <Table.Td>
                        <Text size="xs" ff="monospace" truncate="end" maw={220}>
                          {d.agent || (d.url ? 'Defaults to URL' : 'Any')}
                        </Text>
                      </Table.Td>
                      <Table.Td>
                        <Badge size="xs" color={(d.action || 'allow') === 'allow' ? 'teal' : 'indigo'} variant="light">
                          {d.action || 'allow'}
                        </Badge>
                      </Table.Td>
                      <Table.Td>
                        <Code>{d.url ? (d.refresh_interval && d.refresh_interval !== '0s' ? d.refresh_interval : '1h') : 'file'}</Code>
                      </Table.Td>
                      <Table.Td>
                        <Group gap={2} wrap="nowrap">
                          <Tooltip label="Edit directory" withArrow>
                            <ActionIcon aria-label="Edit directory" size="sm" variant="subtle" onClick={() => openEdit(idx)}>
                              <IconEdit size={14} />
                            </ActionIcon>
                          </Tooltip>
                          <Tooltip
                            label={isServerOnlyFile ? 'Remove local JWKS file directories in aegis.yaml on the server' : 'Delete directory'}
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
          </Table.ScrollContainer>
        )}
      </Card>

      <Modal opened={modalOpen} onClose={close} title={editIdx === null ? 'Add key directory' : 'Edit key directory'} size="md">
        <form onSubmit={saveDirectory}>
          <Stack gap="sm">
            {modalErr && (
              <Alert color="red" variant="light">
                {modalErr}
              </Alert>
            )}
            <TextInput
              label={<FieldLabel label="Name" tip="Identifier used in logs and web_bot_auth:<name> tags." />}
              placeholder="chatgpt-agent"
              value={dName}
              onChange={(e) => setDName(e.currentTarget.value)}
              required
            />
            {dSource === 'url' ? (
              <>
                <TextInput
                  label={<FieldLabel label="Directory URL" tip="HTTPS endpoint serving the bot's Ed25519 JWK set." />}
                  placeholder="https://bot.example.com/.well-known/http-message-signatures-directory"
                  value={dURL}
                  onChange={(e) => setDURL(e.currentTarget.value)}
                  required
                />
                <SimpleGrid cols={2}>
                  <TextInput
                    label={<FieldLabel label="Refresh interval" tip="How often to sync keys, between 1m and 24h." />}
                    placeholder="1h"
                    value={dRefresh}
                    onChange={(e) => setDRefresh(e.currentTarget.value)}
                  />
                  <Select
                    label={<FieldLabel label="On match" tip="Allow bypasses challenges. Tag only lets policy rules decide." />}
                    data={[
                      { value: 'allow', label: 'Allow (safelist)' },
                      { value: 'tag', label: 'Tag only' },
                    ]}
                    value={dAction}
                    allowDeselect={false}
                    onChange={(v) => v && setDAction(v)}
                  />
                </SimpleGrid>
                <Switch
                  label={<FieldLabel label="Allow plaintext HTTP" tip="Permit http:// URLs for local or LAN testing only." />}
                  checked={dInsecure}
                  onChange={(e) => setDInsecure(e.currentTarget.checked)}
                />
                <Text size="xs" c="dimmed">
                  Local JWKS file directories are server-only and must be added in <Code>aegis.yaml</Code> on the server.
                </Text>
              </>
            ) : (
              <>
                <TextInput
                  label={<FieldLabel label="JWKS file path" tip="Path to a local JSON Web Key Set file." />}
                  description="Change in aegis.yaml on the server"
                  value={dPath}
                  disabled
                  rightSection={<IconLock size={14} />}
                />
                <Select
                  label={<FieldLabel label="On match" tip="Allow bypasses challenges. Tag only lets policy rules decide." />}
                  data={[
                    { value: 'allow', label: 'Allow (safelist)' },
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
                      ? 'Optional origin or URL to pin. Defaults to the directory URL when left blank.'
                      : 'Optional HTTPS origin or URL to pin. Leave blank to skip agent pinning.'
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
    </Stack>
  );
}
