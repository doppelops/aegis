import { useEffect, useState } from 'react';
import {
  ActionIcon,
  Badge,
  Button,
  Card,
  Code,
  Group,
  Modal,
  MultiSelect,
  NumberInput,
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
import { IconArrowDown, IconArrowUp, IconCheck, IconDeviceFloppy, IconEdit, IconPlus, IconTrash } from '@tabler/icons-react';
import { AegisConfig, RuleConfig } from '../api/configTypes';

interface Props {
  cfg: AegisConfig | null;
  canApply: boolean;
  saving: boolean;
  onSave: (next: AegisConfig) => Promise<void>;
  onValidate: (next: AegisConfig) => Promise<void>;
}

const STARTER_PRESETS = [
  { id: 'public-discovery', label: 'Public Discovery', desc: 'Allows robots.txt, sitemap.xml, llms.txt, ACME, and well-known files' },
  { id: 'link-previews', label: 'Link Previews', desc: 'Skips challenges for Slack, Discord, Telegram, Twitter, and OpenGraph bots' },
  { id: 'common-probes', label: 'Block Common Probes', desc: 'Hard-blocks /.env, /wp-login.php, /.git, phpMyAdmin, and scanner paths' },
  { id: 'ai-scrapers', label: 'Challenge AI Scrapers', desc: 'Adds PoW score weight to GPTBot, ClaudeBot, CCBot, Bytespider, and headless UAs' },
];

export function PoliciesPage({ cfg, canApply, saving, onSave, onValidate }: Props) {
  const [draft, setDraft] = useState<AegisConfig | null>(cfg);
  const [profileName, setProfileName] = useState<string>('default');
  const [modalOpen, { open, close }] = useDisclosure(false);
  const [editIdx, setEditIdx] = useState<number | null>(null);

  const [ruleId, setRuleId] = useState('');
  const [ruleAction, setRuleAction] = useState('deny');
  const [ruleMode, setRuleMode] = useState('');
  const [ruleWeight, setRuleWeight] = useState<number>(60);
  const [rulePaths, setRulePaths] = useState('');
  const [ruleMethods, setRuleMethods] = useState<string[]>([]);
  const [ruleASNs, setRuleASNs] = useState('');
  const [ruleUAs, setRuleUAs] = useState('');
  const [ruleTags, setRuleTags] = useState('');
  const [ruleCel, setRuleCel] = useState('');

  useEffect(() => {
    if (cfg) {
      const cloned = structuredClone(cfg);
      setDraft(cloned);
      const names = Object.keys(cloned.policies?.profiles ?? {});
      setProfileName((prev) => (names.length > 0 && !names.includes(prev) ? names[0] : prev));
    }
  }, [cfg]);

  if (!draft) return <Text c="dimmed">Loading policies...</Text>;

  const profiles = draft.policies?.profiles ?? {};
  const profileNames = Object.keys(profiles).length > 0 ? Object.keys(profiles) : ['default'];
  const current = profiles[profileName] ?? { presets: [], rules: [] };
  const activePresets = current.presets ?? [];
  const rules = current.rules ?? [];

  const updateProfile = (fn: (p: { enforcement?: string; presets: string[]; rules: RuleConfig[] }) => void) => {
    const next = structuredClone(draft);
    if (!next.policies) next.policies = { profiles: {} };
    if (!next.policies.profiles) next.policies.profiles = {};
    const prof = next.policies.profiles[profileName] ?? { presets: [], rules: [] };
    if (!prof.presets) prof.presets = [];
    if (!prof.rules) prof.rules = [];
    fn(prof as { enforcement?: string; presets: string[]; rules: RuleConfig[] });
    next.policies.profiles[profileName] = prof;
    setDraft(next);
  };

  const togglePreset = (id: string, checked: boolean) => {
    updateProfile((p) => {
      p.presets = checked ? Array.from(new Set([...p.presets, id])) : p.presets.filter((x) => x !== id);
    });
  };

  const openAdd = () => {
    setEditIdx(null);
    setRuleId(`rule-${rules.length + 1}`);
    setRuleAction('deny');
    setRuleMode('');
    setRuleWeight(60);
    setRulePaths('');
    setRuleMethods([]);
    setRuleASNs('');
    setRuleUAs('');
    setRuleTags('');
    setRuleCel('');
    open();
  };

  const openEdit = (idx: number) => {
    const r = rules[idx];
    setEditIdx(idx);
    setRuleId(r.id);
    setRuleAction(r.action || 'weight');
    setRuleMode(r.mode ?? '');
    setRuleWeight(r.weight ?? 60);
    setRulePaths((r.paths ?? []).join(', '));
    setRuleMethods(r.methods ?? []);
    setRuleASNs((r.asn ?? []).join(', '));
    setRuleUAs('');
    setRuleTags((r.tags ?? []).join(', '));
    setRuleCel(r.cel ?? '');
    open();
  };

  const splitList = (s: string) => s.split(',').map((x) => x.trim()).filter(Boolean);
  const splitLines = (s: string) => s.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);

  const saveRule = (e: React.FormEvent) => {
    e.preventDefault();
    const r: RuleConfig = { id: ruleId.trim() };
    const paths = splitList(rulePaths);
    const tags = splitList(ruleTags);
    const asns = splitList(ruleASNs)
      .map((s) => parseInt(s.replace(/^AS/i, ''), 10))
      .filter((n) => !Number.isNaN(n) && n > 0);
    const uas = splitLines(ruleUAs);
    if (paths.length) r.paths = paths;
    if (ruleMethods.length) r.methods = ruleMethods;
    if (asns.length) r.asn = asns;
    if (tags.length) r.tags = tags;
    const uaCel = uas.map((u) => `req.ua.contains(${JSON.stringify(u)})`).join(' || ');
    const cel = ruleCel.trim();
    const combinedCel = uaCel && cel ? `(${uaCel}) && (${cel})` : uaCel || cel;
    if (combinedCel) r.cel = combinedCel;
    if (ruleAction === 'weight') {
      r.weight = ruleWeight;
    } else {
      r.action = ruleAction;
      if ((ruleAction === 'allow' || ruleAction === 'deny') && ruleMode) {
        r.mode = ruleMode;
      }
      if (ruleAction === 'skip_challenge' && editIdx !== null && rules[editIdx]?.weight) {
        r.weight = rules[editIdx].weight;
      }
    }
    updateProfile((p) => {
      if (editIdx === null) p.rules.push(r);
      else p.rules[editIdx] = r;
    });
    close();
  };

  const moveRule = (idx: number, delta: number) => {
    const target = idx + delta;
    if (target < 0 || target >= rules.length) return;
    updateProfile((p) => {
      const tmp = p.rules[idx];
      p.rules[idx] = p.rules[target];
      p.rules[target] = tmp;
    });
  };

  return (
    <Stack gap="md">
      <Group justify="space-between" align="center" wrap="wrap">
        <div>
          <Title order={2}>Rules &amp; Presets</Title>
          <Text size="sm" c="dimmed">
            Manage allow/deny/skip-challenge/PoW rules and built-in starter presets per route profile
          </Text>
        </div>
        <Group gap="xs">
          <Select
            size="sm"
            data={profileNames}
            value={profileName}
            onChange={(v) => v && setProfileName(v)}
            w={180}
          />
          <Button variant="light" size="sm" loading={saving} leftSection={<IconCheck size={16} />} onClick={() => onValidate(draft)}>
            Validate
          </Button>
          <Button size="sm" color="teal" loading={saving} disabled={!canApply} leftSection={<IconDeviceFloppy size={16} />} onClick={() => onSave(draft)}>
            Save &amp; Apply
          </Button>
        </Group>
      </Group>

      <Card withBorder padding="md">
        <Text fw={600} mb="sm">Built-in Policy Presets ({profileName})</Text>
        <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
          {STARTER_PRESETS.map((p) => (
            <Card key={p.id} withBorder padding="sm" radius="sm">
              <Group justify="space-between" wrap="nowrap">
                <div>
                  <Text size="sm" fw={600}>{p.label}</Text>
                  <Text size="xs" c="dimmed">{p.desc}</Text>
                </div>
                <Switch
                  checked={activePresets.includes(p.id)}
                  onChange={(e) => togglePreset(p.id, e.currentTarget.checked)}
                />
              </Group>
            </Card>
          ))}
        </SimpleGrid>
      </Card>

      <Card withBorder padding="md">
        <Group justify="space-between" mb="sm">
          <div>
            <Text fw={600}>Custom Policy Rules (Evaluated Top-to-Bottom)</Text>
            <Text size="xs" c="dimmed">Explicit rules evaluate before presets.</Text>
          </div>
          <Button size="xs" leftSection={<IconPlus size={14} />} onClick={openAdd}>
            Add Rule
          </Button>
        </Group>
        {rules.length === 0 ? (
          <Text size="sm" c="dimmed">No custom rules in this profile.</Text>
        ) : (
          <Table.ScrollContainer minWidth={720}>
            <Table striped highlightOnHover verticalSpacing="xs">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>ID</Table.Th>
                  <Table.Th>Effect</Table.Th>
                  <Table.Th>Matchers (Paths / Methods / Tags / CEL)</Table.Th>
                  <Table.Th w={130}>Actions</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {rules.map((r, idx) => (
                  <Table.Tr key={`${r.id}-${idx}`}>
                    <Table.Td><Code>{r.id}</Code></Table.Td>
                    <Table.Td>
                      <Group gap={4}>
                        {r.action ? (
                          <Badge color={r.action === 'allow' ? 'teal' : r.action === 'deny' ? 'red' : 'blue'} variant="light">
                            {r.action}
                          </Badge>
                        ) : (
                          <Badge color={(r.weight ?? 0) > 0 ? 'orange' : 'teal'} variant="light">
                            weight {(r.weight ?? 0) > 0 ? `+${r.weight}` : r.weight}
                          </Badge>
                        )}
                        {r.mode && (
                          <Badge size="xs" color={r.mode === 'shadow' ? 'yellow' : 'indigo'} variant="outline">
                            {r.mode}
                          </Badge>
                        )}
                      </Group>
                    </Table.Td>
                    <Table.Td>
                      <Stack gap={2}>
                        {r.paths && r.paths.length > 0 && <Text size="xs">Endpoints: <Code>{r.paths.join(', ')}</Code></Text>}
                        {r.methods && r.methods.length > 0 && <Text size="xs">Methods: <Code>{r.methods.join(', ')}</Code></Text>}
                        {r.asn && r.asn.length > 0 && <Text size="xs">ASNs: <Code>{r.asn.map((a) => `AS${a}`).join(', ')}</Code></Text>}
                        {r.tags && r.tags.length > 0 && <Text size="xs">Tags: <Code>{r.tags.join(', ')}</Code></Text>}
                        {r.cel && <Text size="xs">UA / CEL: <Code>{r.cel}</Code></Text>}
                      </Stack>
                    </Table.Td>
                    <Table.Td>
                      <Group gap={4}>
                        <ActionIcon size="sm" variant="subtle" disabled={idx === 0} onClick={() => moveRule(idx, -1)}>
                          <IconArrowUp size={14} />
                        </ActionIcon>
                        <ActionIcon size="sm" variant="subtle" disabled={idx === rules.length - 1} onClick={() => moveRule(idx, 1)}>
                          <IconArrowDown size={14} />
                        </ActionIcon>
                        <ActionIcon size="sm" variant="subtle" onClick={() => openEdit(idx)}>
                          <IconEdit size={14} />
                        </ActionIcon>
                        <ActionIcon size="sm" variant="subtle" color="red" onClick={() => updateProfile((p) => { p.rules.splice(idx, 1); })}>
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

      <Modal opened={modalOpen} onClose={close} title={editIdx === null ? 'Add Policy Rule' : 'Edit Policy Rule'} size="lg">
        <form onSubmit={saveRule}>
          <Stack gap="sm">
            <TextInput label="Rule ID" value={ruleId} onChange={(e) => setRuleId(e.currentTarget.value)} required />
            <SimpleGrid cols={2}>
              <Select
                label="Rule Effect"
                data={[
                  { value: 'weight', label: 'Add Score Weight (triggers PoW/MetaRefresh)' },
                  { value: 'allow', label: 'Allow (bypass all friction)' },
                  { value: 'deny', label: 'Deny (HTTP 403 block)' },
                  { value: 'skip_challenge', label: 'Skip Challenge (keep deny rules active)' },
                ]}
                value={ruleAction}
                onChange={(v) => v && setRuleAction(v)}
              />
              {ruleAction === 'weight' && (
                <NumberInput label="Score Weight" min={-100} max={200} value={ruleWeight} onChange={(v) => typeof v === 'number' && setRuleWeight(v)} />
              )}
              {(ruleAction === 'allow' || ruleAction === 'deny') && (
                <Select
                  label="Mode Override"
                  data={[
                    { value: '', label: 'Inherit Global/Profile Mode' },
                    { value: 'enforce', label: 'Enforce' },
                    { value: 'shadow', label: 'Shadow (Observe Only)' },
                  ]}
                  value={ruleMode}
                  onChange={(v) => setRuleMode(v ?? '')}
                />
              )}
            </SimpleGrid>
            <TextInput label="Banned / Matched Endpoints (comma-separated globs)" placeholder="/.env, /wp-login.php, /api/admin/*" value={rulePaths} onChange={(e) => setRulePaths(e.currentTarget.value)} />
            <SimpleGrid cols={2}>
              <MultiSelect
                label="HTTP Methods"
                placeholder="Any method"
                data={['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS']}
                value={ruleMethods}
                onChange={setRuleMethods}
              />
              <TextInput label="ASNs (comma-separated)" placeholder="14061, 16276, AS24940" value={ruleASNs} onChange={(e) => setRuleASNs(e.currentTarget.value)} />
            </SimpleGrid>
            <Textarea
              label="User-Agent Substrings (one per line)"
              description="Matches any request whose User-Agent contains one of these lines (compiles to CEL; commas preserved)"
              placeholder={'GPTBot\nScrapy\npython-requests'}
              minRows={2}
              autosize
              value={ruleUAs}
              onChange={(e) => setRuleUAs(e.currentTarget.value)}
            />
            <TextInput label="Signal Tags (comma-separated, ! to negate)" placeholder="feed:datacenter, !feed:safelist" value={ruleTags} onChange={(e) => setRuleTags(e.currentTarget.value)} />
            <TextInput
              label="Advanced CEL Expression (optional)"
              placeholder='req.ua.contains("Scrapy") || "X-Api-Key" in headers'
              styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)' } }}
              value={ruleCel}
              onChange={(e) => setRuleCel(e.currentTarget.value)}
            />
            <Group justify="flex-end" mt="sm">
              <Button variant="default" onClick={close}>Cancel</Button>
              <Button type="submit">Save Rule</Button>
            </Group>
          </Stack>
        </form>
      </Modal>
    </Stack>
  );
}
