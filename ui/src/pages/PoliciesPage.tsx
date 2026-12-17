import { useEffect, useState } from 'react';
import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Code,
  Group,
  Modal,
  SegmentedControl,
  Select,
  Stack,
  Switch,
  Table,
  Text,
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
import { RuleBuilderModal, RuleModalStart } from '../components/RuleBuilderModal';
import type { RuleDraft } from '../utils/ruleBuilder';
import { ConfigPageHeader } from '../components/PageHeader';
import { EmptyState, SectionCard, SettingRow, StatusBadge } from '../components/ui';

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
  ruleSeed?: RuleSeed | null;
  onConsumeRuleSeed?: () => void;
}

/** A rule the Console proposes (from a 1-click action): the profile to add it to and the builder's starting point. */
export interface RuleSeed {
  profile: string;
  draft: RuleDraft;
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
  {
    id: 'datacenter-deny',
    label: 'Block datacenter traffic',
    desc: 'Blocks cloud/datacenter networks outside safelists with 403. Blocks VPN users, privacy relays, and corporate proxies on hosting IPs too — use Challenge if you want humans on those networks to pass.',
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
  ruleSeed,
  onConsumeRuleSeed,
}: Props) {
  const [newProfileOpen, { open: openNewProfile, close: closeNewProfile }] = useDisclosure(false);
  const [newProfileName, setNewProfileName] = useState('');
  const [newProfileErr, setNewProfileErr] = useState<string | null>(null);
  const [ruleModal, setRuleModal] = useState<{ start: RuleModalStart; key: number } | null>(null);

  const profiles = draft?.policies?.profiles ?? {};
  const profileNames = Array.from(new Set(['default', ...Object.keys(profiles)]));

  useEffect(() => {
    if (draft && !profileNames.includes(selectedProfile)) {
      onSelectProfile(profileNames[0] ?? 'default');
    }
  }, [draft, profileNames, selectedProfile, onSelectProfile]);

  // A 1-click rule action elsewhere in the Console opens the builder here, filled in, on the profile it chose.
  useEffect(() => {
    if (!ruleSeed || !draft || ruleSeed.profile !== selectedProfile) return;
    setRuleModal({ start: { draft: ruleSeed.draft }, key: Date.now() });
    onConsumeRuleSeed?.();
  }, [ruleSeed, draft, selectedProfile, onConsumeRuleSeed]);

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

  const openAdd = () => setRuleModal({ start: {}, key: Date.now() });
  const openEdit = (idx: number) => setRuleModal({ start: { rule: rules[idx], index: idx }, key: Date.now() });
  const saveRule = (rule: RuleConfig) => {
    const idx = ruleModal?.start.index;
    updateProfile((p) => {
      if (idx === undefined) p.rules.push(rule);
      else p.rules[idx] = rule;
    });
    setRuleModal(null);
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
    <div className="aegis-page">
      <ConfigPageHeader
        title="Profiles & rules"
        description="Reusable preset and rule sets assigned to one or more routes."
        dirty={dirty}
        canApply={canApply}
        canValidate={isAdmin}
        saving={saving}
        onValidate={onValidate}
        onSave={onSave}
        onDiscard={onDiscard}
      />

      <SectionCard
        title="Profile settings"
        description="Pick a profile to edit its mode, presets, and custom rules."
      >
        <Stack gap="md">
          <Group justify="space-between" align="flex-end" wrap="wrap" gap="sm">
            <Group gap="xs" align="flex-end" wrap="wrap">
              <Select
                label={<FieldLabel label="Active profile" tip="Choose a profile to view or edit." />}
                data={profileNames}
                value={profileName}
                allowDeselect={false}
                onChange={(v) => v && onSelectProfile(v)}
                w={220}
              />
              <Button
                variant="default"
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
                  tip="Overrides global enforcement for routes using this profile, unless a route sets its own mode."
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

          <div className="aegis-banner-row">
            <Group gap="xs" align="center" wrap="wrap">
              <Text size="xs" c="dimmed">
                Assigned routes:
              </Text>
              {sitesUsingProfile.length === 0 ? (
                <Text size="xs" c="dimmed">
                  None yet. Assign this profile on the Routes page.
                </Text>
              ) : (
                sitesUsingProfile.map((s) => (
                  <Badge
                    key={s.name}
                    size="sm"
                    variant="default"
                    className="aegis-clickable-row"
                    onClick={() => onOpenSite(s.name)}
                  >
                    {s.name}
                  </Badge>
                ))
              )}
            </Group>
          </div>
        </Stack>
      </SectionCard>

      <SectionCard
        title="Starter rule presets"
        description={
          <>
            Built-in rule bundles for <Code>{profileName}</Code>. Custom rules below run before presets.
          </>
        }
      >
        <div className="aegis-setting-list">
          {STARTER_PRESETS.map((p) => (
            <SettingRow
              key={p.id}
              label={p.label}
              description={p.desc}
              control={
                <Switch
                  aria-label={p.label}
                  checked={activePresets.includes(p.id)}
                  onChange={(e) => togglePreset(p.id, e.currentTarget.checked)}
                />
              }
            />
          ))}
        </div>
      </SectionCard>

      <SectionCard
        title="Custom rules"
        description="Checked top to bottom. The first matching allow or block rule stops evaluation; score rules add points."
        rightSection={
          <Button size="xs" leftSection={<IconPlus size={14} />} onClick={openAdd}>
            Add rule
          </Button>
        }
        flush
      >
        {rules.length === 0 ? (
          <EmptyState
            title={`No custom rules in ${profileName}`}
            description="Add a rule to allow, challenge, block, or score requests by path, IP list, network, or User-Agent."
          />
        ) : (
          <div className="aegis-table-wrap">
            <Table highlightOnHover>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th w={36}>#</Table.Th>
                  <Table.Th>Rule</Table.Th>
                  <Table.Th>Action</Table.Th>
                  <Table.Th>Conditions</Table.Th>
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
                          <StatusBadge
                            size="xs"
                            tone={r.action === 'allow' ? 'allow' : r.action === 'deny' ? 'block' : 'challenge'}
                          >
                            {r.action === 'allow' ? 'Allow' : r.action === 'deny' ? 'Block (403)' : 'Challenge'}
                          </StatusBadge>
                        ) : !r.weight && r.emit_tag ? (
                          <Badge size="xs" variant="light" color="violet">
                            Tag only
                          </Badge>
                        ) : (
                          <Badge size="xs" variant="default">
                            score {(r.weight ?? 0) > 0 ? `+${r.weight}` : r.weight}
                          </Badge>
                        )}
                        {r.emit_tag && (
                          <Badge size="xs" variant="outline" color="violet" tt="none">
                            {r.emit_tag}
                          </Badge>
                        )}
                        {r.mode && (
                          <StatusBadge size="xs" tone={r.mode === 'shadow' ? 'watch' : 'enforce'}>
                            {r.mode === 'shadow' ? 'Watch only' : 'Enforce'}
                          </StatusBadge>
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
          </div>
        )}
      </SectionCard>

      <Modal opened={newProfileOpen} onClose={closeNewProfile} title="New profile" size="sm">
        <form onSubmit={handleCreateProfile}>
          <Stack gap="sm">
            {newProfileErr && (
              <Alert color="red" variant="light">
                {newProfileErr}
              </Alert>
            )}
            <TextInput
              label={<FieldLabel label="Profile name" tip="Short identifier used to assign this profile to routes." />}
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

      {ruleModal && (
        <RuleBuilderModal
          key={ruleModal.key}
          opened
          onClose={() => setRuleModal(null)}
          start={ruleModal.start}
          profileName={profileName}
          takenIds={rules.filter((_, i) => i !== ruleModal.start.index).map((r) => r.id)}
          powThreshold={draft.scoring?.thresholds?.pow}
          onSave={saveRule}
        />
      )}
    </div>
  );
}
