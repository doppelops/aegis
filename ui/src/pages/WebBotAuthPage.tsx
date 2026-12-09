import { useEffect, useState } from 'react';
import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Card,
  Code,
  Group,
  Modal,
  SegmentedControl,
  Select,
  SimpleGrid,
  Stack,
  Switch,
  Table,
  Text,
  TextInput,
  Title,
} from '@mantine/core';
import { useDisclosure } from '@mantine/hooks';
import { IconCheck, IconDeviceFloppy, IconEdit, IconPlus, IconTrash } from '@tabler/icons-react';
import { AegisConfig, WebBotAuthConfig, WebBotAuthDirectoryConfig } from '../api/configTypes';

interface Props {
  cfg: AegisConfig | null;
  canApply: boolean;
  saving: boolean;
  onSave: (next: AegisConfig) => Promise<void>;
  onValidate: (next: AegisConfig) => Promise<void>;
}

const defaultWebBotAuth = (): WebBotAuthConfig => ({
  enabled: false,
  max_clock_skew: '1m',
  max_signature_age: '10m',
  directories: [],
});

export function WebBotAuthPage({ cfg, canApply, saving, onSave, onValidate }: Props) {
  const [draft, setDraft] = useState<AegisConfig | null>(cfg);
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

  useEffect(() => {
    if (cfg) setDraft(structuredClone(cfg));
  }, [cfg]);

  if (!draft) return <Text c="dimmed">Loading Web Bot Auth settings...</Text>;

  const wba: WebBotAuthConfig = draft.web_bot_auth ?? defaultWebBotAuth();
  const dirs = wba.directories ?? [];

  const update = (fn: (c: AegisConfig) => void) => {
    const next = structuredClone(draft);
    if (!next.web_bot_auth) next.web_bot_auth = defaultWebBotAuth();
    if (!next.web_bot_auth.directories) next.web_bot_auth.directories = [];
    fn(next);
    setDraft(next);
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
      setModalErr(`Directory name and ${dSource === 'url' ? 'URL' : 'file path'} cannot be blank.`);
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
    update((c) => {
      if (!c.web_bot_auth.directories) c.web_bot_auth.directories = [];
      if (editIdx === null) c.web_bot_auth.directories.push(entry);
      else c.web_bot_auth.directories[editIdx] = entry;
    });
    close();
  };

  return (
    <Stack gap="md">
      <Group justify="space-between" align="center" wrap="wrap">
        <div>
          <Title order={2}>Web Bot Auth (RFC 9421)</Title>
          <Text size="sm" c="dimmed">
            Cryptographically verify Ed25519 HTTP Message Signatures from trusted crawlers and AI agents via synced JWK directories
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
        <Stack gap="md">
          <Group justify="space-between">
            <div>
              <Text fw={600}>Signature Verification</Text>
              <Text size="xs" c="dimmed">
                Verifies <Code>Signature-Input</Code>, <Code>Signature</Code>, and <Code>Signature-Agent</Code> headers off pre-synced keys (zero hot-path fetches).
              </Text>
            </div>
            <Switch
              size="md"
              checked={wba.enabled}
              onChange={(e) => {
                const checked = e.currentTarget.checked;
                update((c) => { c.web_bot_auth.enabled = checked; });
              }}
              label={wba.enabled ? 'Enabled' : 'Disabled'}
            />
          </Group>
          {wba.enabled && dirs.length === 0 && (
            <Alert color="yellow" variant="light">
              Web Bot Auth is enabled, but no trusted JWK directories are configured yet — verification will not match any bots until you add a directory below.
            </Alert>
          )}
          <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="md">
            <TextInput
              label="Max Clock Skew"
              description="Allowed skew on created/expires timestamps [0s, 5m]"
              placeholder="1m"
              value={wba.max_clock_skew ?? ''}
              onChange={(e) => {
                const v = e.currentTarget.value;
                update((c) => { c.web_bot_auth.max_clock_skew = v; });
              }}
            />
            <TextInput
              label="Max Signature Age"
              description="Maximum expires - created window [10s, 1h]"
              placeholder="10m"
              value={wba.max_signature_age ?? ''}
              onChange={(e) => {
                const v = e.currentTarget.value;
                update((c) => { c.web_bot_auth.max_signature_age = v; });
              }}
            />
          </SimpleGrid>
        </Stack>
      </Card>

      <Card withBorder padding="md">
        <Group justify="space-between" mb="sm">
          <div>
            <Text fw={600}>Trusted Ed25519 JWK Directories</Text>
            <Text size="xs" c="dimmed">
              Verified requests emit <Code>web_bot_auth:verified</Code> and <Code>web_bot_auth:&lt;name&gt;</Code> signal tags.
            </Text>
          </div>
          <Button size="xs" leftSection={<IconPlus size={14} />} onClick={openAdd}>
            Add Directory
          </Button>
        </Group>
        {dirs.length === 0 ? (
          <Text size="sm" c="dimmed">No trusted JWK directories configured yet.</Text>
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
                {dirs.map((d, idx) => (
                  <Table.Tr key={`${d.name}-${idx}`}>
                    <Table.Td><Code>{d.name}</Code></Table.Td>
                    <Table.Td>
                      <Text size="xs" ff="monospace" truncate="end" maw={300}>
                        {d.url || d.path}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs" ff="monospace" truncate="end" maw={220}>
                        {d.agent || (d.url ? '(defaults to URL)' : '—')}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Badge size="xs" color={(d.action || 'allow') === 'allow' ? 'teal' : 'indigo'} variant="light">
                        {d.action || 'allow'}
                      </Badge>
                    </Table.Td>
                    <Table.Td><Code>{d.url ? (d.refresh_interval && d.refresh_interval !== '0s' ? d.refresh_interval : '1h') : 'file'}</Code></Table.Td>
                    <Table.Td>
                      <Group gap={4}>
                        <ActionIcon aria-label="Edit directory" size="sm" variant="subtle" onClick={() => openEdit(idx)}>
                          <IconEdit size={14} />
                        </ActionIcon>
                        <ActionIcon aria-label="Delete directory" size="sm" variant="subtle" color="red" onClick={() => update((c) => { c.web_bot_auth.directories?.splice(idx, 1); })}>
                          <IconTrash size={14} />
                        </ActionIcon>
                      </Group>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Table.ScrollContainer>
        )}
      </Card>

      <Modal opened={modalOpen} onClose={close} title={editIdx === null ? 'Add Trusted JWK Directory' : 'Edit Trusted JWK Directory'} size="md">
        <form onSubmit={saveDirectory}>
          <Stack gap="sm">
            {modalErr && <Alert color="red" variant="light">{modalErr}</Alert>}
            <TextInput label="Directory Name" placeholder="chatgpt-agent" value={dName} onChange={(e) => setDName(e.currentTarget.value)} required />
            <SegmentedControl
              fullWidth
              value={dSource}
              onChange={(v) => setDSource(v as 'url' | 'file')}
              data={[
                { value: 'url', label: 'Remote HTTPS Directory URL' },
                { value: 'file', label: 'Local JWKS File Path' },
              ]}
            />
            {dSource === 'url' ? (
              <>
                <TextInput
                  label="Directory URL"
                  placeholder="https://bot.example.com/.well-known/http-message-signatures-directory"
                  value={dURL}
                  onChange={(e) => setDURL(e.currentTarget.value)}
                  required
                />
                <SimpleGrid cols={2}>
                  <TextInput label="Refresh Interval [1m, 24h]" placeholder="1h" value={dRefresh} onChange={(e) => setDRefresh(e.currentTarget.value)} />
                  <Select
                    label="Action on Match"
                    data={[
                      { value: 'allow', label: 'Allow (Safelist)' },
                      { value: 'tag', label: 'Tag Only (Policy Rules)' },
                    ]}
                    value={dAction}
                    onChange={(v) => v && setDAction(v)}
                  />
                </SimpleGrid>
                <Switch
                  label="Allow plaintext http:// (LAN / local testing only)"
                  checked={dInsecure}
                  onChange={(e) => setDInsecure(e.currentTarget.checked)}
                />
              </>
            ) : (
              <>
                <TextInput
                  label="Local JWKS JSON File Path"
                  placeholder="/etc/aegis/bot-jwks.json"
                  value={dPath}
                  onChange={(e) => setDPath(e.currentTarget.value)}
                  required
                />
                <Select
                  label="Action on Match"
                  data={[
                    { value: 'allow', label: 'Allow (Safelist)' },
                    { value: 'tag', label: 'Tag Only (Policy Rules)' },
                  ]}
                  value={dAction}
                  onChange={(v) => v && setDAction(v)}
                />
              </>
            )}
            <TextInput
              label="Expected Signature-Agent (optional)"
              description={
                dSource === 'url'
                  ? 'Origin or full HTTPS URL; defaults to Directory URL when omitted'
                  : 'Optional Signature-Agent HTTPS URL or origin to pin (no agent pinning if blank)'
              }
              placeholder="https://bot.example.com"
              value={dAgent}
              onChange={(e) => setDAgent(e.currentTarget.value)}
            />
            <Group justify="flex-end" mt="sm">
              <Button variant="default" onClick={close}>Cancel</Button>
              <Button type="submit">Save Directory</Button>
            </Group>
          </Stack>
        </form>
      </Modal>
    </Stack>
  );
}
