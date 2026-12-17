import { useState } from 'react';
import { ActionIcon, Alert, Button, Code, Group, NumberInput, SimpleGrid, Stack, Switch, Text, TextInput, Tooltip } from '@mantine/core';
import { IconPlus, IconTrash } from '@tabler/icons-react';
import { AegisConfig, PoppyConfig } from '../../api/configTypes';
import { FieldLabel } from '../../components/FieldLabel';
import { SectionCard, SettingRow } from '../../components/ui';

interface Props {
  draft: AegisConfig;
  onChange: (updater: (c: AegisConfig) => void) => void;
}

export const defaultPoppy = (): PoppyConfig => ({ enabled: false, max_age: '1m', invalid_score: 45, allowed_clients: [] });

// httpsProblem says why s is not an https address of the kind Aegis accepts, or ''.
export function httpsProblem(s: string, audience = false): string {
  let u: URL;
  try {
    u = new URL(s);
  } catch {
    return 'Enter a full address that starts with https://';
  }
  if (u.protocol !== 'https:' || !u.host) return 'The address must start with https://';
  if (u.username || u.password || s.includes('#')) return 'Leave out a user name and anything after #';
  if (audience && (u.search || s.endsWith('/'))) return 'Leave out a query and the trailing /';
  return '';
}

// PoppyCard edits poppy: the Personal Agent Protocol (Poppy) session checks.
export function PoppyCard({ draft, onChange }: Props) {
  const poppy = draft.poppy ?? defaultPoppy();
  const agents = poppy.allowed_clients ?? [];
  const [newAgent, setNewAgent] = useState('');
  const [agentErr, setAgentErr] = useState('');
  const update = (fn: (p: PoppyConfig) => void) =>
    onChange((c) => {
      if (!c.poppy) c.poppy = defaultPoppy();
      fn(c.poppy);
    });
  const addAgent = () => {
    const v = newAgent.trim();
    const problem = httpsProblem(v) || (agents.includes(v) ? 'This agent is listed already' : '');
    setAgentErr(problem);
    if (problem) return;
    update((p) => {
      p.allowed_clients = [...(p.allowed_clients ?? []), v];
    });
    setNewAgent('');
  };
  const audienceErr = poppy.audience ? httpsProblem(poppy.audience, true) : '';

  return (
    <SectionCard
      testId="poppy-card"
      title="Personal agents (Poppy)"
      description="Checks the signed Poppy-Session header that Personal Agent Protocol agents send for a person. Only the agents you list are checked; Aegis reads their keys in the background. Requests without the header are not touched."
      rightSection={
        <Switch
          data-testid="poppy-enabled"
          aria-label="Check Poppy sessions"
          checked={poppy.enabled}
          onChange={(e) => {
            const checked = e.currentTarget.checked;
            update((p) => {
              p.enabled = checked;
            });
          }}
          label={poppy.enabled ? 'On' : 'Off'}
        />
      }
    >
      <Stack gap="md">
        {poppy.enabled && agents.length === 0 && (
          <Alert color="yellow" variant="light" data-testid="poppy-no-agents">
            Checking is on, but no agents are listed, so every session is only tagged <Code>poppy:unchecked</Code>. Add each agent's
            client_id below.
          </Alert>
        )}
        <Stack gap={6}>
          <FieldLabel label="Agents to check" tip="Each agent's client_id: the https address of its client metadata, which the agent's operator publishes." />
          {agents.map((a) => (
            <Group key={a} gap="xs" wrap="nowrap">
              <Text size="sm" ff="monospace" style={{ flex: 1, wordBreak: 'break-all' }}>
                {a}
              </Text>
              <Tooltip label="Stop checking this agent">
                <ActionIcon
                  variant="subtle"
                  color="red"
                  aria-label={`Remove ${a}`}
                  onClick={() =>
                    update((p) => {
                      p.allowed_clients = (p.allowed_clients ?? []).filter((x) => x !== a);
                    })
                  }
                >
                  <IconTrash size={16} />
                </ActionIcon>
              </Tooltip>
            </Group>
          ))}
          <Group gap="xs" align="flex-start" wrap="nowrap">
            <TextInput
              style={{ flex: 1 }}
              aria-label="Agent client_id"
              placeholder="https://agent.example/client.json"
              value={newAgent}
              error={agentErr || undefined}
              onChange={(e) => {
                setNewAgent(e.currentTarget.value);
                setAgentErr('');
              }}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  e.preventDefault();
                  addAgent();
                }
              }}
            />
            <Button variant="default" leftSection={<IconPlus size={16} />} onClick={addAgent}>
              Add agent
            </Button>
          </Group>
        </Stack>
        <SimpleGrid cols={{ base: 1, sm: 3 }} spacing="md">
          <TextInput
            label={<FieldLabel label="This site's identifier" tip="The aud a session must name. Leave empty for https://<the site's host>; set it to your issuer if the site runs a Poppy issuer." />}
            placeholder="https://<the site's host>"
            value={poppy.audience ?? ''}
            error={audienceErr || undefined}
            onChange={(e) => {
              const v = e.currentTarget.value.trim();
              update((p) => {
                if (v) p.audience = v;
                else delete p.audience;
              });
            }}
          />
          <TextInput
            label={<FieldLabel label="Session age window" tip="How far a session's time may be from now (5s to 10m)." />}
            placeholder="1m"
            value={poppy.max_age ?? ''}
            onChange={(e) => {
              const v = e.currentTarget.value;
              update((p) => {
                p.max_age = v;
              });
            }}
          />
          <NumberInput
            label={<FieldLabel label="Forged or broken session" tip="Score added to a request whose session does not check out (0 to 100). 0 only tags it poppy:invalid." />}
            min={0}
            max={100}
            clampBehavior="strict"
            allowDecimal={false}
            value={poppy.invalid_score ?? 45}
            onChange={(v) =>
              update((p) => {
                p.invalid_score = typeof v === 'number' ? v : 0;
              })
            }
          />
        </SimpleGrid>
        <div className="aegis-setting-list">
          <SettingRow
            label="Let checked agents skip challenges"
            description="A request whose session checks out goes straight through. Bans still apply. Off: it is only tagged poppy:verified, for your rules."
            control={
              <Switch
                data-testid="poppy-allow-verified"
                aria-label="Let checked agents skip challenges"
                checked={Boolean(poppy.allow_verified)}
                onChange={(e) => {
                  const checked = e.currentTarget.checked;
                  update((p) => {
                    p.allow_verified = checked;
                  });
                }}
              />
            }
          />
        </div>
      </Stack>
    </SectionCard>
  );
}
