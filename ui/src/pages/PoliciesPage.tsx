import { useEffect, useState } from 'react';
import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Card,
  Code,
  Divider,
  Group,
  Modal,
  MultiSelect,
  NumberInput,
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
import {
  IconArrowDown,
  IconArrowUp,
  IconEdit,
  IconPlus,
  IconTrash,
} from '@tabler/icons-react';
import { AegisConfig, ProfileConfig, RuleConfig } from '../api/configTypes';
import { FieldLabel } from '../components/FieldLabel';
import { ConfigPageHeader } from '../components/PageHeader';
import { parseASNs } from '../utils/input';

interface Props {
  draft: AegisConfig | null;
  dirty: boolean;
  canApply: boolean;
  isAdmin?: boolean;
  saving: boolean;
  selectedProfile: string;
  onSelectProfile: (name: string) => void;
  onChange: (updater: (c: AegisConfig) => void) => void;
  onSave: () => void;
  onValidate: () => void;
  onDiscard: () => void;
  onOpenSite: (routeName: string) => void;
}

const STARTER_PRESETS = [
  { id: 'public-discovery', label: 'Public discovery', desc: 'Allows robots.txt, sitemap.xml, llms.txt, ACME, and well-known paths.' },
  { id: 'link-previews', label: 'Link previews', desc: 'Skips challenges for Slack, Discord, Telegram, Twitter, and OpenGraph bots. Anyone can claim to be one, so a scraper can use this to skip challenges too.' },
  { id: 'common-probes', label: 'Block common probes', desc: 'Denies /.env, /wp-login.php, /.git, phpMyAdmin, and common scanner paths.' },
  { id: 'ai-scrapers', label: 'Challenge AI scrapers', desc: 'Adds score weight to GPTBot, ClaudeBot, CCBot, Bytespider, and headless browsers.' },
  { id: 'ai-training', label: 'Challenge AI training crawlers', desc: 'Asks GPTBot, ClaudeBot, CCBot, Bytespider, Amazonbot, and Meta-ExternalAgent for a proof of work. Search crawlers and assistants that fetch a page for a person are left alone.' },
  { id: 'agent-endpoints', label: 'Agent endpoints', desc: 'For an MCP, A2A, or agent site: /mcp, /a2a, /.well-known, llms.txt, openapi.json, and agent skills skip challenges, while bans and rate limits still apply.' },
  {
    id: 'datacenter-challenge',
    label: 'Challenge datacenter traffic',
    desc: 'Adds +25 score to cloud/datacenter networks outside safelists (reaches PoW with a datacenter feed while keeping verified crawlers allowed).',
  },
];

export function PoliciesPage({
  draft,
  dirty,
  canApply,
  isAdmin = true,
  saving,
  selectedProfile,
  onSelectProfile,
  onChange,
  onSave,
  onValidate,
  onDiscard,
  onOpenSite,
}: Props) {
  const [modalOpen, { open, close }] = useDisclosure(false);
  const [newProfileOpen, { open: openNewProfile, close: closeNewProfile }] = useDisclosure(false);
  const [newProfileName, setNewProfileName] = useState('');
  const [newProfileErr, setNewProfileErr] = useState<string | null>(null);
  const [editIdx, setEditIdx] = useState<number | null>(null);

  const [ruleId, setRuleId] = useState('');
  const [ruleAction, setRuleAction] = useState('deny');
  const [ruleMode, setRuleMode] = useState('');
  const [ruleWeight, setRuleWeight] = useState<number>(60);
  const [rulePaths, setRulePaths] = useState('');
  const [ruleMethods, setRuleMethods] = useState<string[]>([]);
  const [ruleASNs, setRuleASNs] = useState('');
  const [asnError, setAsnError] = useState('');
  const [ruleUAs, setRuleUAs] = useState('');
  const [ruleTags, setRuleTags] = useState('');
  const [ruleCel, setRuleCel] = useState('');

  const profiles = draft?.policies?.profiles ?? {};
  const profileNames = Array.from(new Set(['default', ...Object.keys(profiles)]));

  useEffect(() => {
    if (draft && !profileNames.includes(selectedProfile)) {
      onSelectProfile(profileNames[0] ?? 'default');
    }
  }, [draft, profileNames, selectedProfile, onSelectProfile]);

  if (!draft) return <Text c="dimmed">Loading profiles and rules...</Text>;

  const profileName = profileNames.includes(selectedProfile) ? selectedProfile : profileNames[0] ?? 'default';
  const current: ProfileConfig = profiles[profileName] ?? { presets: [], rules: [] };
  const activePresets = current.presets ?? [];
  const rules = current.rules ?? [];

  const sitesUsingProfile = (draft.server?.proxy?.routes ?? []).filter(
    (r) => (r.profile || 'default') === profileName,
  );

  const updateProfile = (fn: (p: { enforcement?: string; presets: string[]; rules: RuleConfig[] }) => void) => {
    onChange((c) => {
      if (!c.policies) c.policies = { profiles: {} };
      if (!c.policies.profiles) c.policies.profiles = {};
      const prof = c.policies.profiles[profileName] ?? { presets: [], rules: [] };
      if (!prof.presets) prof.presets = [];
      if (!prof.rules) prof.rules = [];
      fn(prof as { enforcement?: string; presets: string[]; rules: RuleConfig[] });
      c.policies.profiles[profileName] = prof;
    });
  };

  const togglePreset = (id: string, checked: boolean) => {
    updateProfile((p) => {
      p.presets = checked ? Array.from(new Set([...p.presets, id])) : p.presets.filter((x) => x !== id);
    });
  };

  const handleCreateProfile = (e: React.FormEvent) => {
    e.preventDefault();
    const clean = newProfileName.trim();
    if (!clean) {
      setNewProfileErr('Enter a profile name.');
      return;
    }
    if (!/^[a-zA-Z0-9_-]+$/.test(clean)) {
      setNewProfileErr('Use letters, numbers, hyphens, or underscores.');
      return;
    }
    if (profileNames.includes(clean)) {
      setNewProfileErr('A profile with that name already exists.');
      return;
    }
    onChange((c) => {
      if (!c.policies) c.policies = { profiles: {} };
      if (!c.policies.profiles) c.policies.profiles = {};
      c.policies.profiles[clean] = { presets: ['public-discovery'], rules: [] };
    });
    onSelectProfile(clean);
    setNewProfileName('');
    setNewProfileErr(null);
    closeNewProfile();
  };

  const handleDeleteProfile = () => {
    if (profileName === 'default' || sitesUsingProfile.length > 0) return;
    onChange((c) => {
      if (c.policies?.profiles) {
        delete c.policies.profiles[profileName];
      }
    });
    onSelectProfile('default');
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
    setAsnError('');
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
    setAsnError('');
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
    const { asns, invalid } = parseASNs(ruleASNs);
    if (invalid.length) {
      setAsnError(`Not a network number: ${invalid.join(', ')}`);
      return;
    }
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

  const canDeleteProfile = profileName !== 'default' && sitesUsingProfile.length === 0;
  const deleteProfileTip =
    profileName === 'default'
      ? 'The default profile cannot be deleted.'
      : sitesUsingProfile.length > 0
        ? 'Reassign sites using this profile before deleting it.'
        : 'Delete this profile.';

  return (
    <Stack gap="md">
      <ConfigPageHeader
        title="Profiles & Rules"
        description="Reusable preset and rule sets attached to one or more sites."
        dirty={dirty}
        canApply={canApply}
        canValidate={isAdmin}
        saving={saving}
        onValidate={onValidate}
        onSave={onSave}
        onDiscard={onDiscard}
      />

      <Card withBorder padding="md">
        <Stack gap="md">
          <Group justify="space-between" align="flex-end" wrap="wrap" gap="sm">
            <Group gap="xs" align="flex-end" wrap="wrap">
              <Select
                label={<FieldLabel label="Active profile" tip="Choose a policy profile to view or edit." />}
                data={profileNames}
                value={profileName}
                allowDeselect={false}
                onChange={(v) => v && onSelectProfile(v)}
                w={220}
              />
              <Button
                variant="light"
                size="sm"
                leftSection={<IconPlus size={14} />}
                onClick={() => {
                  setNewProfileName('');
                  setNewProfileErr(null);
                  openNewProfile();
                }}
              >
                New profile
              </Button>
              <Tooltip label={deleteProfileTip} withArrow>
                <span>
                  <ActionIcon
                    variant="subtle"
                    color="red"
                    size="lg"
                    disabled={!canDeleteProfile}
                    onClick={handleDeleteProfile}
                    aria-label="Delete profile"
                  >
                    <IconTrash size={16} />
                  </ActionIcon>
                </span>
              </Tooltip>
            </Group>

            <div>
              <Text size="xs" fw={500} mb={4}>
                <FieldLabel
                  label="Profile mode"
                  tip="Overrides global mode for sites using this profile, unless the site itself sets a mode."
                />
              </Text>
              <SegmentedControl
                size="xs"
                value={current.enforcement || 'inherit'}
                onChange={(v) =>
                  updateProfile((p) => {
                    if (v === 'enforce' || v === 'shadow') p.enforcement = v;
                    else delete p.enforcement;
                  })
                }
                data={[
                  { value: 'inherit', label: 'Inherit global' },
                  { value: 'shadow', label: 'Watch only' },
                  { value: 'enforce', label: 'Enforce' },
                ]}
              />
            </div>
          </Group>

          <Paper withBorder p="xs" radius="md">
            <Group gap="xs" align="center" wrap="wrap">
              <Text size="xs" c="dimmed">
                Assigned sites:
              </Text>
              {sitesUsingProfile.length === 0 ? (
                <Text size="xs" c="dimmed">
                  None yet. Assign this profile on the Sites page.
                </Text>
              ) : (
                sitesUsingProfile.map((s) => (
                  <Badge
                    key={s.name}
                    size="sm"
                    variant="light"
                    color="indigo"
                    style={{ cursor: 'pointer' }}
                    onClick={() => onOpenSite(s.name)}
                  >
                    {s.name}
                  </Badge>
                ))
              )}
            </Group>
          </Paper>
        </Stack>
      </Card>

      <Card withBorder padding="md">
        <Stack gap="sm">
          <div>
            <Text fw={600}>Starter presets</Text>
            <Text size="xs" c="dimmed">
              Built-in rule bundles for <Code>{profileName}</Code>. Custom rules run before presets.
            </Text>
          </div>
          <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
            {STARTER_PRESETS.map((p) => (
              <Paper key={p.id} withBorder p="sm" radius="md">
                <Group justify="space-between" wrap="nowrap" gap="sm">
                  <div>
                    <Text size="sm" fw={600}>
                      {p.label}
                    </Text>
                    <Text size="xs" c="dimmed">
                      {p.desc}
                    </Text>
                  </div>
                  <Switch
                    checked={activePresets.includes(p.id)}
                    onChange={(e) => togglePreset(p.id, e.currentTarget.checked)}
                  />
                </Group>
              </Paper>
            ))}
          </SimpleGrid>
        </Stack>
      </Card>

      <Card withBorder padding="md">
        <Group justify="space-between" align="flex-start" mb="sm" wrap="wrap">
          <div>
            <Text fw={600}>Custom rules</Text>
            <Text size="xs" c="dimmed">
              Checked in order. The first matching allow or deny rule stops evaluation; weight rules add to the running score.
            </Text>
          </div>
          <Button size="xs" leftSection={<IconPlus size={14} />} onClick={openAdd}>
            Add rule
          </Button>
        </Group>
        {rules.length === 0 ? (
          <Text size="sm" c="dimmed">
            No custom rules in <Code>{profileName}</Code>.
          </Text>
        ) : (
          <Table.ScrollContainer minWidth={720}>
            <Table striped highlightOnHover verticalSpacing="xs">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th w={36}>#</Table.Th>
                  <Table.Th>Rule</Table.Th>
                  <Table.Th>Effect</Table.Th>
                  <Table.Th>Matchers</Table.Th>
                  <Table.Th w={130}>Actions</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {rules.map((r, idx) => (
                  <Table.Tr key={`${r.id}-${idx}`}>
                    <Table.Td>
                      <Text size="xs" c="dimmed" ff="monospace">
                        {idx + 1}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Code>{r.id}</Code>
                    </Table.Td>
                    <Table.Td>
                      <Group gap={4}>
                        {r.action ? (
                          <Badge color={r.action === 'allow' ? 'teal' : r.action === 'deny' ? 'red' : 'blue'} variant="light">
                            {r.action}
                          </Badge>
                        ) : (
                          <Badge color={(r.weight ?? 0) > 0 ? 'orange' : 'teal'} variant="light">
                            score {(r.weight ?? 0) > 0 ? `+${r.weight}` : r.weight}
                          </Badge>
                        )}
                        {r.mode && (
                          <Badge size="xs" color={r.mode === 'shadow' ? 'gray' : 'indigo'} variant="outline">
                            {r.mode === 'shadow' ? 'watch only' : 'enforce'}
                          </Badge>
                        )}
                      </Group>
                    </Table.Td>
                    <Table.Td>
                      <Stack gap={2}>
                        {r.paths && r.paths.length > 0 && (
                          <Text size="xs">
                            Paths: <Code>{r.paths.join(', ')}</Code>
                          </Text>
                        )}
                        {r.methods && r.methods.length > 0 && (
                          <Text size="xs">
                            Methods: <Code>{r.methods.join(', ')}</Code>
                          </Text>
                        )}
                        {r.asn && r.asn.length > 0 && (
                          <Text size="xs">
                            ASNs: <Code>{r.asn.map((a) => `AS${a}`).join(', ')}</Code>
                          </Text>
                        )}
                        {r.tags && r.tags.length > 0 && (
                          <Text size="xs">
                            Tags: <Code>{r.tags.join(', ')}</Code>
                          </Text>
                        )}
                        {r.cel && (
                          <Text size="xs">
                            Expression: <Code>{r.cel}</Code>
                          </Text>
                        )}
                      </Stack>
                    </Table.Td>
                    <Table.Td>
                      <Group gap={2} wrap="nowrap">
                        <Tooltip label="Move up" withArrow>
                          <span>
                            <ActionIcon aria-label="Move up" size="sm" variant="subtle" disabled={idx === 0} onClick={() => moveRule(idx, -1)}>
                              <IconArrowUp size={14} />
                            </ActionIcon>
                          </span>
                        </Tooltip>
                        <Tooltip label="Move down" withArrow>
                          <span>
                            <ActionIcon aria-label="Move down" size="sm" variant="subtle" disabled={idx === rules.length - 1} onClick={() => moveRule(idx, 1)}>
                              <IconArrowDown size={14} />
                            </ActionIcon>
                          </span>
                        </Tooltip>
                        <Tooltip label="Edit rule" withArrow>
                          <ActionIcon aria-label="Edit rule" size="sm" variant="subtle" onClick={() => openEdit(idx)}>
                            <IconEdit size={14} />
                          </ActionIcon>
                        </Tooltip>
                        <Tooltip label="Delete rule" withArrow>
                          <ActionIcon
                            aria-label="Delete rule"
                            size="sm"
                            variant="subtle"
                            color="red"
                            onClick={() =>
                              updateProfile((p) => {
                                p.rules.splice(idx, 1);
                              })
                            }
                          >
                            <IconTrash size={14} />
                          </ActionIcon>
                        </Tooltip>
                      </Group>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Table.ScrollContainer>
        )}
      </Card>

      <Modal opened={newProfileOpen} onClose={closeNewProfile} title="New policy profile" size="sm">
        <form onSubmit={handleCreateProfile}>
          <Stack gap="sm">
            {newProfileErr && (
              <Alert color="red" variant="light">
                {newProfileErr}
              </Alert>
            )}
            <TextInput
              label={<FieldLabel label="Profile name" tip="Short identifier used to assign this profile to sites." />}
              placeholder="strict-api"
              value={newProfileName}
              onChange={(e) => setNewProfileName(e.currentTarget.value)}
              required
              autoFocus
            />
            <Group justify="flex-end" mt="xs">
              <Button variant="default" onClick={closeNewProfile}>
                Cancel
              </Button>
              <Button type="submit">Create profile</Button>
            </Group>
          </Stack>
        </form>
      </Modal>

      <Modal opened={modalOpen} onClose={close} title={editIdx === null ? 'Add rule' : 'Edit rule'} size="lg">
        <form onSubmit={saveRule}>
          <Stack gap="sm">
            <TextInput
              label={<FieldLabel label="Rule ID" tip="Unique name shown in logs and the request simulator." />}
              value={ruleId}
              onChange={(e) => setRuleId(e.currentTarget.value)}
              required
            />
            <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
              <Select
                label={<FieldLabel label="Effect" tip="What happens when all matchers below match a request." />}
                data={[
                  { value: 'weight', label: 'Add score weight' },
                  { value: 'allow', label: 'Allow immediately' },
                  { value: 'deny', label: 'Deny (HTTP 403)' },
                  { value: 'skip_challenge', label: 'Skip challenges (keep deny rules)' },
                ]}
                value={ruleAction}
                allowDeselect={false}
                onChange={(v) => v && setRuleAction(v)}
              />
              {ruleAction === 'weight' && (
                <NumberInput
                  label={<FieldLabel label="Score delta" tip="Points added to the request risk score. Negative values lower risk." />}
                  min={-100}
                  max={200}
                  value={ruleWeight}
                  onChange={(v) => typeof v === 'number' && setRuleWeight(v)}
                />
              )}
              {(ruleAction === 'allow' || ruleAction === 'deny') && (
                <Select
                  label={<FieldLabel label="Mode" tip="Optional mode override for this rule alone." />}
                  data={[
                    { value: '', label: 'Inherit' },
                    { value: 'enforce', label: 'Enforce' },
                    { value: 'shadow', label: 'Watch only' },
                  ]}
                  value={ruleMode}
                  allowDeselect={false}
                  onChange={(v) => setRuleMode(v ?? '')}
                />
              )}
            </SimpleGrid>

            <Divider label="Matchers (all filled fields must match)" labelPosition="left" mt="xs" />

            <TextInput
              label={<FieldLabel label="Paths" tip="Exact paths or /prefix/* globs separated by commas." />}
              placeholder="/.env, /wp-login.php, /api/admin/*"
              value={rulePaths}
              onChange={(e) => setRulePaths(e.currentTarget.value)}
            />
            <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
              <MultiSelect
                label={<FieldLabel label="HTTP methods" tip="Leave empty to match any method." />}
                placeholder="Any method"
                data={['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS']}
                value={ruleMethods}
                onChange={setRuleMethods}
              />
              <TextInput
                label={<FieldLabel label="ASNs" tip="Autonomous System Numbers separated by commas, with or without AS prefix." />}
                placeholder="14061, 16276, AS24940"
                value={ruleASNs}
                onChange={(e) => {
                  setRuleASNs(e.currentTarget.value);
                  setAsnError('');
                }}
                error={asnError || undefined}
              />
            </SimpleGrid>
            <Textarea
              label={
                <FieldLabel
                  label="User-Agent contains"
                  tip="One substring per line. Matches if User-Agent contains any line (compiled into CEL)."
                />
              }
              placeholder={'GPTBot\nScrapy\npython-requests'}
              minRows={2}
              autosize
              value={ruleUAs}
              onChange={(e) => setRuleUAs(e.currentTarget.value)}
            />
            <TextInput
              label={
                <FieldLabel
                  label="Signal tags"
                  tip="All listed tags must match. Prefix a tag with ! to require its absence, separated by commas."
                />
              }
              placeholder="feed:datacenter, !feed:safelist"
              value={ruleTags}
              onChange={(e) => setRuleTags(e.currentTarget.value)}
            />

            <Divider label="Advanced" labelPosition="left" mt="xs" />

            <TextInput
              label={
                <FieldLabel
                  label="CEL expression"
                  tip="Optional Common Expression Language predicate with req.*, headers, tags, and score."
                />
              }
              placeholder='req.ua.contains("Scrapy") || "X-Api-Key" in headers'
              styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)' } }}
              value={ruleCel}
              onChange={(e) => setRuleCel(e.currentTarget.value)}
            />
            <Group justify="flex-end" mt="sm">
              <Button variant="default" onClick={close}>
                Cancel
              </Button>
              <Button type="submit">Save rule</Button>
            </Group>
          </Stack>
        </form>
      </Modal>
    </Stack>
  );
}
