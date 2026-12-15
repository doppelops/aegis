import { useState } from 'react';
import {
  ActionIcon,
  Alert,
  Button,
  Checkbox,
  Collapse,
  Divider,
  Group,
  Modal,
  MultiSelect,
  NumberInput,
  Paper,
  Radio,
  Select,
  SimpleGrid,
  Stack,
  Text,
  Textarea,
  TextInput,
} from '@mantine/core';
import { IconChevronDown, IconChevronRight, IconPlus, IconTrash } from '@tabler/icons-react';
import type { RuleConfig } from '../api/configTypes';
import { parseASNs } from '../utils/input';
import {
  BOT_SIGNATURE_STATES,
  CONDITION_OPTIONS,
  CondType,
  Condition,
  OUTCOME_CHOICES,
  Outcome,
  RuleDraft,
  compileDraft,
  draftProblem,
  emitTagProblem,
  emptyDraft,
  parseRule,
  suggestRuleId,
  summarizeDraft,
} from '../utils/ruleBuilder';
import { FieldLabel } from './FieldLabel';

const METHODS = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS'];

/** What the modal opens with: a new rule, a builder draft (1-click actions), or an existing rule. */
export interface RuleModalStart {
  draft?: RuleDraft;
  rule?: RuleConfig;
  /** Index of the rule being edited; undefined for a new rule. */
  index?: number;
}

interface Props {
  opened: boolean;
  onClose: () => void;
  start: RuleModalStart;
  profileName: string;
  /** Ids of the other rules in the profile. */
  takenIds: string[];
  /** scoring.thresholds.pow: a Challenge rule adds at least this much score. */
  powThreshold?: number;
  onSave: (rule: RuleConfig) => void;
}

interface RawForm {
  action: string;
  mode: string;
  weight: number;
  emitTag: string;
  paths: string;
  methods: string[];
  asns: string;
  tags: string;
  cel: string;
}

const rawFromRule = (r: RuleConfig): RawForm => ({
  action: r.action || 'weight',
  mode: r.mode ?? '',
  weight: r.weight ?? (r.emit_tag && !r.action ? 0 : 60),
  emitTag: r.emit_tag ?? '',
  paths: (r.paths ?? []).join(', '),
  methods: r.methods ?? [],
  asns: (r.asn ?? []).map((a) => `AS${a}`).join(', '),
  tags: (r.tags ?? []).join(', '),
  cel: r.cel ?? '',
});

const splitList = (s: string) => s.split(',').map((x) => x.trim()).filter(Boolean);

export function RuleBuilderModal({ opened, onClose, start, profileName, takenIds, powThreshold, onSave }: Props) {
  const parsed = start.rule ? parseRule(start.rule) : null;
  // A rule the builder cannot write itself is edited by hand, exactly as it is in the YAML.
  const [raw, setRaw] = useState<RawForm | null>(() => (start.rule && !parsed ? rawFromRule(start.rule) : null));
  const [draft, setDraft] = useState<RuleDraft>(() => start.draft ?? parsed ?? emptyDraft());
  const [ruleId, setRuleId] = useState(start.rule?.id ?? '');
  const [idTouched, setIdTouched] = useState(Boolean(start.rule));
  const [advancedOpen, setAdvancedOpen] = useState(Boolean(raw));
  const [error, setError] = useState('');

  const autoId = suggestRuleId(draft, takenIds);
  const shownId = idTouched ? ruleId : autoId;

  const setCondition = (i: number, patch: Partial<Condition>) =>
    setDraft((d) => ({ ...d, conditions: d.conditions.map((c, j) => (j === i ? { ...c, ...patch } : c)) }));

  const setOutcome = (outcome: Outcome) =>
    setDraft((d) => ({
      ...d,
      outcome,
      keepCrawlers: outcome === 'challenge' || outcome === 'block' ? (d.outcome === 'challenge' || d.outcome === 'block' ? d.keepCrawlers : true) : false,
      mode: outcome === 'block' || outcome === 'allow' ? d.mode : '',
    }));

  const problem = raw ? '' : draftProblem(draft);

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    const id = shownId.trim();
    if (!id) {
      setError('Give the rule an ID (Advanced).');
      return;
    }
    if (takenIds.includes(id)) {
      setError(`Another rule in ${profileName} is already called ${id}. Change the ID under Advanced.`);
      return;
    }
    if (raw) {
      const rule: RuleConfig = { id };
      const { asns, invalid } = parseASNs(raw.asns);
      if (invalid.length) {
        setError(`Not a network number: ${invalid.join(', ')}`);
        return;
      }
      const emitErr = emitTagProblem(raw.emitTag, false);
      if (emitErr) {
        setError(emitErr);
        return;
      }
      const paths = splitList(raw.paths);
      const tags = splitList(raw.tags);
      if (paths.length) rule.paths = paths;
      if (raw.methods.length) rule.methods = raw.methods;
      if (asns.length) rule.asn = asns;
      if (tags.length) rule.tags = tags;
      if (raw.cel.trim()) rule.cel = raw.cel.trim();
      if (raw.emitTag.trim()) rule.emit_tag = raw.emitTag.trim();
      if (raw.action === 'weight') {
        if (raw.weight !== 0 || !rule.emit_tag) rule.weight = raw.weight;
      } else {
        rule.action = raw.action;
        if ((raw.action === 'allow' || raw.action === 'deny') && raw.mode) rule.mode = raw.mode;
        if (raw.action === 'skip_challenge' && start.rule?.weight) rule.weight = start.rule.weight;
      }
      onSave(rule);
      return;
    }
    if (problem) {
      setError(problem);
      return;
    }
    onSave({ id, ...compileDraft(draft, powThreshold) });
  };

  const showKeep = draft.outcome === 'challenge' || draft.outcome === 'block';
  const showMode = draft.outcome === 'block' || draft.outcome === 'allow';

  return (
    <Modal opened={opened} onClose={onClose} title={start.index === undefined ? 'Add rule' : 'Edit rule'} size="lg">
      <form onSubmit={submit}>
        <Stack gap="sm">
          <Text size="xs" c="dimmed">
            Rules for profile <b>{profileName}</b>. Rules are checked in order.
          </Text>

          {!raw && (
            <>
              <Paper withBorder p="sm" radius="md" bg="var(--mantine-color-blue-light)" data-testid="rule-summary">
                <Text size="sm" fw={500}>
                  {summarizeDraft(draft)}
                </Text>
              </Paper>

              <Divider label="When" labelPosition="left" />
              <Stack gap="xs">
                {draft.conditions.map((c, i) => {
                  const opt = CONDITION_OPTIONS.find((o) => o.value === c.type);
                  return (
                    <Group key={i} gap="xs" align="flex-start" wrap="nowrap">
                      <Select
                        aria-label={`Condition ${i + 1} type`}
                        w={200}
                        allowDeselect={false}
                        data={CONDITION_OPTIONS.map((o) => ({ value: o.value, label: o.label }))}
                        value={c.type}
                        onChange={(v) => v && setCondition(i, { type: v as CondType, value: v === c.type ? c.value : v === 'botsig' ? 'invalid' : '' })}
                      />
                      {c.type === 'datacenter' ? (
                        <Text size="sm" c="dimmed" pt={6} style={{ flex: 1 }}>
                          {opt?.tip}
                        </Text>
                      ) : c.type === 'botsig' ? (
                        <Select
                          aria-label={`Condition ${i + 1} value`}
                          style={{ flex: 1 }}
                          allowDeselect={false}
                          description={opt?.tip}
                          data={BOT_SIGNATURE_STATES.map((st) => ({ value: st.value, label: st.label }))}
                          value={c.value}
                          onChange={(v) => v && setCondition(i, { value: v })}
                        />
                      ) : c.type === 'ua' ? (
                        <Textarea
                          aria-label={`Condition ${i + 1} value`}
                          style={{ flex: 1 }}
                          placeholder={opt?.placeholder}
                          description={opt?.tip}
                          minRows={1}
                          autosize
                          value={c.value}
                          onChange={(e) => setCondition(i, { value: e.currentTarget.value })}
                        />
                      ) : c.type === 'method' ? (
                        <MultiSelect
                          aria-label={`Condition ${i + 1} value`}
                          style={{ flex: 1 }}
                          placeholder="Pick methods"
                          data={METHODS}
                          value={splitList(c.value)}
                          onChange={(v) => setCondition(i, { value: v.join(', ') })}
                        />
                      ) : (
                        <TextInput
                          aria-label={`Condition ${i + 1} value`}
                          style={{ flex: 1 }}
                          placeholder={opt?.placeholder}
                          description={opt?.tip}
                          value={c.value}
                          onChange={(e) => setCondition(i, { value: e.currentTarget.value })}
                        />
                      )}
                      <ActionIcon
                        mt={4}
                        variant="subtle"
                        color="red"
                        aria-label={`Remove condition ${i + 1}`}
                        disabled={draft.conditions.length === 1}
                        onClick={() => setDraft((d) => ({ ...d, conditions: d.conditions.filter((_, j) => j !== i) }))}
                      >
                        <IconTrash size={14} />
                      </ActionIcon>
                    </Group>
                  );
                })}
                <Group>
                  <Button
                    size="compact-xs"
                    variant="light"
                    leftSection={<IconPlus size={12} />}
                    onClick={() => setDraft((d) => ({ ...d, conditions: [...d.conditions, { type: 'path', value: '' }] }))}
                  >
                    Add condition
                  </Button>
                  <Text size="xs" c="dimmed">
                    All conditions must match. Several values in one condition mean any of them.
                  </Text>
                </Group>
              </Stack>

              {showKeep && (
                <Checkbox
                  label="Keep verified search & AI crawlers allowed"
                  description="Real Googlebot, Bingbot and the other crawlers you safelisted are never caught by this rule."
                  checked={draft.keepCrawlers}
                  onChange={(e) => setDraft((d) => ({ ...d, keepCrawlers: e.currentTarget.checked }))}
                />
              )}

              <Divider label="Then" labelPosition="left" />
              <Radio.Group value={draft.outcome} onChange={(v) => setOutcome(v as Outcome)} aria-label="Then">
                <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="xs">
                  {OUTCOME_CHOICES.map((o) => (
                    <Radio key={o.value} value={o.value} label={o.label} description={o.tip} />
                  ))}
                </SimpleGrid>
              </Radio.Group>
              {draft.outcome === 'tag' && (
                <TextInput
                  label={
                    <FieldLabel
                      label="Stamp tag"
                      tip="Tag stamped onto matching requests (namespace:name, e.g. custom:webmcp). Searchable in Events and usable in downstream rules or Crawler pacing."
                    />
                  }
                  placeholder="custom:webmcp"
                  styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)' } }}
                  value={draft.emitTag ?? ''}
                  onChange={(e) => setDraft((d) => ({ ...d, emitTag: e.currentTarget.value }))}
                />
              )}
              {showMode ? (
                <Select
                  label={<FieldLabel label="Mode" tip="Inherit follows the profile and global setting. Watch only logs what this rule would do without doing it." />}
                  w={220}
                  allowDeselect={false}
                  data={[
                    { value: '', label: 'Inherit' },
                    { value: 'enforce', label: 'Enforce' },
                    { value: 'shadow', label: 'Watch only' },
                  ]}
                  value={draft.mode}
                  onChange={(v) => setDraft((d) => ({ ...d, mode: (v ?? '') as RuleDraft['mode'] }))}
                />
              ) : draft.outcome === 'tag' ? (
                <Text size="xs" c="dimmed">
                  Tag-only rules always record matching requests in Events (under Watched and ?tag=) without blocking or challenging.
                </Text>
              ) : (
                <Text size="xs" c="dimmed">
                  A Challenge or Skip rule follows the Enforce / Watch only setting of the profile and the route.
                </Text>
              )}
            </>
          )}

          {raw && (
            <Alert color="blue" variant="light" title="This rule is edited by hand">
              <Text size="sm">
                It uses settings the guided builder does not write (a custom score, your own tags or an expression), so it keeps the fields you see in
                the YAML. Nothing about it changes unless you edit it here.
              </Text>
              <Button
                mt="xs"
                size="compact-xs"
                variant="light"
                onClick={() => {
                  setRaw(null);
                  setDraft(emptyDraft());
                }}
              >
                Replace it with a guided rule
              </Button>
            </Alert>
          )}

          <Button
            variant="subtle"
            size="compact-sm"
            color="gray"
            leftSection={advancedOpen ? <IconChevronDown size={14} /> : <IconChevronRight size={14} />}
            onClick={() => setAdvancedOpen((o) => !o)}
            style={{ alignSelf: 'flex-start' }}
          >
            Advanced
          </Button>
          <Collapse in={advancedOpen}>
            <Stack gap="sm">
              <TextInput
                label={<FieldLabel label="Rule ID" tip="Unique name shown in logs and the request simulator. Made from the rule above unless you change it." />}
                value={shownId}
                onChange={(e) => {
                  setRuleId(e.currentTarget.value);
                  setIdTouched(true);
                }}
              />
              {!raw && draft.outcome !== 'tag' && (
                <TextInput
                  label={
                    <FieldLabel
                      label="Stamp tag (optional)"
                      tip="Optional tag stamped onto matching requests (namespace:name, e.g. custom:webmcp). Flows into Events, later rules, and Crawler pacing."
                    />
                  }
                  placeholder="custom:webmcp"
                  styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)' } }}
                  value={draft.emitTag ?? ''}
                  onChange={(e) => setDraft((d) => ({ ...d, emitTag: e.currentTarget.value }))}
                />
              )}
              {!raw && (
                <Button
                  size="compact-xs"
                  variant="light"
                  style={{ alignSelf: 'flex-start' }}
                  onClick={() => {
                    setRaw(rawFromRule({ id: shownId, ...compileDraft(draft, powThreshold) }));
                    setIdTouched(true);
                    setRuleId(shownId);
                  }}
                >
                  Edit the rule fields by hand (score, tags, expression)
                </Button>
              )}
              {raw && <RawFields raw={raw} onChange={setRaw} />}
            </Stack>
          </Collapse>

          {(error || problem) && (
            <Text size="sm" c="red" role="alert">
              {error || problem}
            </Text>
          )}
          <Group justify="flex-end" mt="sm">
            <Button variant="default" onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit">Save rule</Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}

function RawFields({ raw, onChange }: { raw: RawForm; onChange: (r: RawForm) => void }) {
  const set = (patch: Partial<RawForm>) => onChange({ ...raw, ...patch });
  return (
    <Stack gap="sm">
      <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
        <Select
          label={<FieldLabel label="Effect" tip="What happens when all matchers below match a request." />}
          data={[
            { value: 'weight', label: 'Add score weight' },
            { value: 'allow', label: 'Allow immediately' },
            { value: 'deny', label: 'Deny (HTTP 403)' },
            { value: 'skip_challenge', label: 'Skip challenges (keep deny rules)' },
          ]}
          value={raw.action}
          allowDeselect={false}
          onChange={(v) => v && set({ action: v })}
        />
        {raw.action === 'weight' && (
          <NumberInput
            label={<FieldLabel label="Score delta" tip="Points added to the request risk score. Negative values lower risk." />}
            min={-100}
            max={200}
            value={raw.weight}
            onChange={(v) => typeof v === 'number' && set({ weight: v })}
          />
        )}
        {(raw.action === 'allow' || raw.action === 'deny') && (
          <Select
            label={<FieldLabel label="Mode" tip="Optional mode override for this rule alone." />}
            data={[
              { value: '', label: 'Inherit' },
              { value: 'enforce', label: 'Enforce' },
              { value: 'shadow', label: 'Watch only' },
            ]}
            value={raw.mode}
            allowDeselect={false}
            onChange={(v) => set({ mode: v ?? '' })}
          />
        )}
      </SimpleGrid>
      <TextInput label={<FieldLabel label="Paths" tip="Exact paths or /prefix/* globs separated by commas." />} value={raw.paths} onChange={(e) => set({ paths: e.currentTarget.value })} />
      <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="sm">
        <MultiSelect label={<FieldLabel label="HTTP methods" tip="Leave empty to match any method." />} placeholder="Any method" data={METHODS} value={raw.methods} onChange={(v) => set({ methods: v })} />
        <TextInput label={<FieldLabel label="ASNs" tip="Autonomous System Numbers separated by commas, with or without AS prefix." />} value={raw.asns} onChange={(e) => set({ asns: e.currentTarget.value })} />
      </SimpleGrid>
      <TextInput
        label={<FieldLabel label="Signal tags" tip="All listed tags must match. Prefix a tag with ! to require its absence, separated by commas." />}
        placeholder="feed:datacenter, !feed:safelist"
        value={raw.tags}
        onChange={(e) => set({ tags: e.currentTarget.value })}
      />
      <TextInput
        label={
          <FieldLabel
            label="Stamp tag (emit_tag)"
            tip="Optional tag stamped onto matching requests (namespace:name, e.g. custom:webmcp). Use score delta 0 for tag-only watch rules."
          />
        }
        placeholder="custom:webmcp"
        styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)' } }}
        value={raw.emitTag}
        onChange={(e) => set({ emitTag: e.currentTarget.value })}
      />
      <TextInput
        label={<FieldLabel label="CEL expression" tip="Optional Common Expression Language predicate with req.*, headers, tags, and score." />}
        placeholder='req.ua.contains("Scrapy") || "X-Api-Key" in headers'
        styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)' } }}
        value={raw.cel}
        onChange={(e) => set({ cel: e.currentTarget.value })}
      />
    </Stack>
  );
}
