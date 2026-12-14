import {
  Badge,
  Divider,
  Group,
  MultiSelect,
  NumberInput,
  SegmentedControl,
  Select,
  SimpleGrid,
  Slider,
  Stack,
  Switch,
  Text,
  TextInput,
} from '@mantine/core';
import { useEffect, useState } from 'react';
import { CodeStepInfo, api } from '../../api/client';
import { AegisConfig, AutomationCheckConfig, InteractionCheckConfig, StepUpConfig } from '../../api/configTypes';
import { FieldLabel } from '../../components/FieldLabel';
import { SectionCard } from '../../components/ui';

interface Props {
  draft: AegisConfig;
  onChange: (updater: (c: AegisConfig) => void) => void;
}

export function ScoringPanel({ draft, onChange }: Props) {
  const [issued, setIssued] = useState<number | null>(null);
  const [codeSteps, setCodeSteps] = useState<CodeStepInfo[]>([]);
  useEffect(() => {
    const controller = new AbortController();
    api
      .getEventSummary({ since: new Date(Date.now() - 24 * 3600_000).toISOString() }, controller.signal)
      .then((s) => setIssued(s.web.challenged))
      .catch(() => setIssued(null));
    api
      .getCapabilities()
      .then((c) => setCodeSteps(c.code_steps ?? []))
      .catch(() => setCodeSteps([]));
    return () => controller.abort();
  }, []);

  const th = draft.scoring.thresholds;
  const pow = draft.scoring.pow_difficulty;
  const lb = draft.scoring.load_backpressure;
  const ch = draft.challenge;
  const argon = ch.pow ?? {};
  const auto = ch.automation ?? { mode: 'off' as const, threshold: 80 };
  const inter = ch.interaction ?? { mode: 'off' as const, threshold: 80 };
  const stepUp = { first: 'hold' as const, hold_ms: 2000, hold_bits: 16, code: 'digits', code_attempts: 3, ...ch.step_up };
  const codeFirst = stepUp.first === 'code';
  const stepLabel = codeFirst ? 'Code' : 'Hold';
  const stepTip = codeFirst
    ? 'Code asks flagged visitors to solve a visual or audio code.'
    : 'Hold asks flagged visitors to press and hold a button (keyboard and screen-reader accessible).';
  const defaultKindOptions = [
    { value: 'pow-sha256', label: 'SHA-256 Proof-of-Work' },
    { value: 'pow-argon2id', label: 'Argon2id Proof-of-Work (WebAssembly)' },
    { value: 'metarefresh', label: 'MetaRefresh redirect check' },
  ];

  const scale = Math.max(100, th.deny + 10);
  const pct = (n: number) => `${Math.max(0, (n / scale) * 100)}%`;

  return (
    <div className="aegis-page">
      <SectionCard
        title="Default enforcement mode"
        description="Applies to all routes unless a route or profile overrides it. Watch only logs decisions without blocking or challenging."
        rightSection={
          <SegmentedControl
            value={draft.server.enforcement}
            onChange={(v) =>
              onChange((c) => {
                c.server.enforcement = v;
              })
            }
            data={[
              { label: 'Enforce', value: 'enforce' },
              { label: 'Watch only', value: 'shadow' },
            ]}
          />
        }
        plainHeader
      >
        <Text size="xs" c="dimmed">
          {draft.server.enforcement === 'shadow'
            ? 'Watch only: requests pass through while Aegis records what it would have challenged or blocked.'
            : 'Enforce: Aegis actively challenges and blocks traffic according to your rules and score thresholds.'}
        </Text>
      </SectionCard>

      <SectionCard
        title="Score thresholds"
        description="Signals from IP lists, rate limits, and rules add points to each request. Higher totals trigger stronger checks."
        rightSection={
          <Group gap="xs" wrap="wrap">
            <Badge variant="default" leftSection={<span className="aegis-dot aegis-dot--neutral" />}>
              0–{th.metarefresh - 1} Allow
            </Badge>
            {th.metarefresh < th.pow && (
              <Badge variant="default" leftSection={<span className="aegis-dot aegis-dot--muted" />}>
                {th.metarefresh}–{th.pow - 1} MetaRefresh
              </Badge>
            )}
            {th.pow < th.deny && (
              <Badge variant="default" leftSection={<span className="aegis-dot aegis-dot--blue" />}>
                {th.pow}–{th.deny - 1} Challenge
              </Badge>
            )}
            <Badge variant="default" leftSection={<span className="aegis-dot aegis-dot--red" />}>
              {th.deny}+ Block (403)
            </Badge>
          </Group>
        }
      >
        <Stack gap="md">
          <div className="aegis-score-bar" aria-hidden="true">
            <div className="aegis-score-seg--allow" style={{ width: pct(th.metarefresh) }} />
            <div className="aegis-score-seg--soft" style={{ width: pct(th.pow - th.metarefresh) }} />
            <div className="aegis-score-seg--challenge" style={{ width: pct(th.deny - th.pow) }} />
            <div className="aegis-score-seg--block" style={{ width: pct(scale - th.deny) }} />
          </div>

          <SimpleGrid cols={{ base: 1, sm: 3 }} spacing="md">
            <NumberInput
              label={<FieldLabel label="MetaRefresh threshold" tip="Score that triggers a lightweight no-JavaScript redirect check." />}
              min={1}
              max={th.pow}
              value={th.metarefresh}
              onChange={(v) =>
                typeof v === 'number' &&
                onChange((c) => {
                  c.scoring.thresholds.metarefresh = v;
                })
              }
            />
            <NumberInput
              label={<FieldLabel label="Challenge threshold" tip="Score that requires a browser Proof-of-Work check." />}
              min={th.metarefresh}
              max={th.deny}
              value={th.pow}
              onChange={(v) =>
                typeof v === 'number' &&
                onChange((c) => {
                  c.scoring.thresholds.pow = v;
                })
              }
            />
            <NumberInput
              label={<FieldLabel label="Block (403) threshold" tip="Score that blocks the request immediately with HTTP 403." />}
              min={th.pow}
              max={1000}
              value={th.deny}
              onChange={(v) =>
                typeof v === 'number' &&
                onChange((c) => {
                  c.scoring.thresholds.deny = v;
                })
              }
            />
          </SimpleGrid>
        </Stack>
      </SectionCard>

      <SectionCard
        title="Browser challenges & pass cookie"
        description="Controls how hard Proof-of-Work is, how non-browser clients are handled, and how solved pass cookies stay tied to one visitor."
      >
        <Stack gap="md">
          <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="lg">
            <div>
              <Group justify="space-between" mb={4}>
                <Text size="sm" fw={500}>
                  <FieldLabel label="Minimum difficulty" tip="Starting Proof-of-Work difficulty at the challenge threshold." />
                </Text>
                <Badge variant="default">{pow.min} bits</Badge>
              </Group>
              <Slider
                min={10}
                max={24}
                value={pow.min}
                onChange={(v) =>
                  onChange((c) => {
                    c.scoring.pow_difficulty.min = v;
                    if (c.scoring.pow_difficulty.max < v) c.scoring.pow_difficulty.max = v;
                  })
                }
                marks={[
                  { value: 12, label: '12 (fast)' },
                  { value: 18, label: '18' },
                  { value: 22, label: '22 (hard)' },
                ]}
                mb="md"
              />
            </div>
            <div>
              <Group justify="space-between" mb={4}>
                <Text size="sm" fw={500}>
                  <FieldLabel label="Maximum difficulty" tip="Highest Proof-of-Work difficulty just below the block threshold." />
                </Text>
                <Badge variant="default">{pow.max} bits</Badge>
              </Group>
              <Slider
                min={pow.min}
                max={26}
                value={pow.max}
                onChange={(v) =>
                  onChange((c) => {
                    c.scoring.pow_difficulty.max = v;
                  })
                }
                marks={[
                  { value: 16, label: '16' },
                  { value: 20, label: '20' },
                  { value: 24, label: '24' },
                ]}
                mb="md"
              />
            </div>
          </SimpleGrid>

          <Divider />

          <SimpleGrid cols={{ base: 1, sm: 3 }} spacing="md">
            <Select
              label={<FieldLabel label="Default challenge" tip="Challenge served whenever a rule or score requires verification." />}
              data={defaultKindOptions}
              value={ch.default_kind}
              allowDeselect={false}
              onChange={(v) =>
                v &&
                onChange((c) => {
                  c.challenge.default_kind = v;
                })
              }
            />
            <Select
              label={
                <FieldLabel
                  label="Non-browser response"
                  tip="Response sent to scripts and API clients (without Accept: text/html) when a challenge is triggered."
                />
              }
              data={[
                { value: 'json_429', label: 'HTTP 429 JSON' },
                { value: 'json_403', label: 'HTTP 403 JSON' },
                { value: 'allow', label: 'Allow through' },
              ]}
              value={ch.non_browser_action}
              allowDeselect={false}
              onChange={(v) =>
                v &&
                onChange((c) => {
                  c.challenge.non_browser_action = v;
                })
              }
            />
            <TextInput
              label={<FieldLabel label="Pass cookie lifetime" tip="How long a solved pass cookie stays valid (for example 6h or 24h)." />}
              placeholder="6h"
              value={ch.token.ttl}
              onChange={(e) => {
                const v = e.currentTarget.value;
                onChange((c) => {
                  c.challenge.token.ttl = v;
                });
              }}
            />
          </SimpleGrid>

          <MultiSelect
            label={
              <FieldLabel
                label="Bind pass cookie to"
                tip="Visitor traits hashed into the cookie so one solved challenge cannot be reused across a scraper fleet."
              />
            }
            data={[
              { value: 'ip_prefix', label: 'IP subnet (/24 IPv4, /56 IPv6)' },
              { value: 'ua', label: 'User-Agent' },
              { value: 'ja4', label: 'TLS fingerprint (JA4)' },
              { value: 'asn', label: 'Network (ASN)' },
            ]}
            value={ch.token.bind_fields ?? []}
            onChange={(v) =>
              onChange((c) => {
                c.challenge.token.bind_fields = v;
              })
            }
          />

          {ch.default_kind === 'pow-argon2id' && (
            <>
              <Divider label="Argon2id WebAssembly settings" labelPosition="left" />
              <SimpleGrid cols={{ base: 1, sm: 3 }} spacing="md">
                <Select
                  label={
                    <FieldLabel
                      label="If WebAssembly is disabled"
                      tip="Reject blocks clients without WebAssembly so scrapers cannot bypass Argon2id; fallback options let them solve SHA-256."
                    />
                  }
                  data={[
                    { value: 'reject', label: 'Require WebAssembly (reject)' },
                    { value: 'sha256_harder', label: 'Harder SHA-256 (+2 bits)' },
                    { value: 'sha256', label: 'Standard SHA-256' },
                  ]}
                  value={argon.wasm_fallback ?? 'reject'}
                  allowDeselect={false}
                  onChange={(v) =>
                    v &&
                    onChange((c) => {
                      c.challenge.pow = c.challenge.pow ?? {};
                      c.challenge.pow.wasm_fallback = v as 'sha256' | 'sha256_harder' | 'reject';
                    })
                  }
                />
                <NumberInput
                  label={<FieldLabel label="Argon2id bits" tip="Leading zero bits required (1 to 12). Default 4 takes about 16 hashes." />}
                  min={1}
                  max={12}
                  value={argon.argon2_bits ?? 4}
                  onChange={(v) =>
                    typeof v === 'number' &&
                    onChange((c) => {
                      c.challenge.pow = c.challenge.pow ?? {};
                      c.challenge.pow.argon2_bits = v;
                    })
                  }
                />
                <NumberInput
                  label={<FieldLabel label="Memory (KiB)" tip="Memory per hash (1024 to 16384 KiB). Default 4096 = 4 MiB." />}
                  min={1024}
                  max={16384}
                  step={1024}
                  value={argon.argon2_memory_kib ?? 4096}
                  onChange={(v) =>
                    typeof v === 'number' &&
                    onChange((c) => {
                      c.challenge.pow = c.challenge.pow ?? {};
                      c.challenge.pow.argon2_memory_kib = v;
                    })
                  }
                />
                <NumberInput
                  label={<FieldLabel label="Passes" tip="Argon2id time-cost passes over memory (1 to 4)." />}
                  min={1}
                  max={4}
                  value={argon.argon2_time ?? 1}
                  onChange={(v) =>
                    typeof v === 'number' &&
                    onChange((c) => {
                      c.challenge.pow = c.challenge.pow ?? {};
                      c.challenge.pow.argon2_time = v;
                    })
                  }
                />
                <NumberInput
                  label={<FieldLabel label="Max concurrent checks" tip="Parallel /verify checks allowed (0 = CPU count up to 4)." />}
                  min={0}
                  max={16}
                  value={argon.argon2_max_concurrent ?? 0}
                  onChange={(v) =>
                    typeof v === 'number' &&
                    onChange((c) => {
                      c.challenge.pow = c.challenge.pow ?? {};
                      c.challenge.pow.argon2_max_concurrent = v;
                    })
                  }
                />
                <NumberInput
                  label={<FieldLabel label="Verify rate limit (/min)" tip="Max /verify submissions per client IP per minute (1 to 600)." />}
                  min={1}
                  max={600}
                  value={argon.verify_rate_limit ?? 30}
                  onChange={(v) =>
                    typeof v === 'number' &&
                    onChange((c) => {
                      c.challenge.pow = c.challenge.pow ?? {};
                      c.challenge.pow.verify_rate_limit = v;
                    })
                  }
                />
              </SimpleGrid>
            </>
          )}
        </Stack>
      </SectionCard>

      <SectionCard
        title="Automated-browser detection"
        description="Inspects challenge answers for standard automation drivers (Playwright, Puppeteer, Selenium). Start in Watch only to test first."
        rightSection={
          <SegmentedControl
            value={auto.mode}
            onChange={(v) =>
              onChange((c) => {
                c.challenge.automation = c.challenge.automation ?? { mode: 'off', threshold: 80 };
                c.challenge.automation.mode = v as AutomationCheckConfig['mode'];
              })
            }
            data={[
              { label: 'Off', value: 'off' },
              { label: 'Watch only', value: 'observe' },
              { label: stepLabel, value: 'step_up' },
              { label: 'Block', value: 'enforce' },
            ]}
          />
        }
      >
        <Stack gap="sm">
          {issued === 0 && (
            <Text size="xs" c="dimmed" data-testid="hint-headless-scoring">
              Runs only when a visitor solves a challenge: 0 runs in the last 24 hours because no challenges fired yet.
            </Text>
          )}
          {auto.mode !== 'off' ? (
            <Group align="flex-end" wrap="wrap" gap="md">
              <NumberInput
                label={
                  <FieldLabel
                    label="Trigger score"
                    tip={`Strong automation signs score 100; weaker signs score 40. Default 80 triggers on 1 strong sign or 2 weak signs. ${stepTip}`}
                  />
                }
                min={20}
                max={200}
                w={180}
                value={auto.threshold}
                onChange={(v) =>
                  typeof v === 'number' &&
                  onChange((c) => {
                    c.challenge.automation = c.challenge.automation ?? { mode: 'off', threshold: 80 };
                    c.challenge.automation.threshold = v;
                  })
                }
              />
              <Text size="xs" c="dimmed" maw={560}>
                Catches default automation tools. Custom browsers that spoof all browser properties may still pass.
              </Text>
            </Group>
          ) : (
            <Text size="xs" c="dimmed">
              Off: browser automation checks are skipped during challenge verification.
            </Text>
          )}
        </Stack>
      </SectionCard>

      <SectionCard
        title="Scripted-input detection"
        description="Flags synthetic pointer/key events, straight-line mouse paths, and machine-exact timing during challenges. Passive, mobile, keyboard, and screen-reader users are never flagged; no coordinates or keystrokes are stored."
        rightSection={
          <SegmentedControl
            value={inter.mode}
            onChange={(v) =>
              onChange((c) => {
                c.challenge.interaction = c.challenge.interaction ?? { mode: 'off', threshold: 80 };
                c.challenge.interaction.mode = v as InteractionCheckConfig['mode'];
              })
            }
            data={[
              { label: 'Off', value: 'off' },
              { label: 'Watch only', value: 'observe' },
              { label: stepLabel, value: 'step_up' },
            ]}
          />
        }
        testId="interaction-check"
      >
        {inter.mode !== 'off' ? (
          <Group align="flex-end" wrap="wrap" gap="md">
            <NumberInput
              label={
                <FieldLabel
                  label="Trigger score"
                  tip={`Synthetic events score 100 and replayed reports 80; straight-line paths or exact timing 40 each. Default 80 triggers on 1 strong or 2 weak signals. ${stepTip}`}
                />
              }
              min={20}
              max={200}
              w={180}
              value={inter.threshold}
              onChange={(v) =>
                typeof v === 'number' &&
                onChange((c) => {
                  c.challenge.interaction = c.challenge.interaction ?? { mode: 'off', threshold: 80 };
                  c.challenge.interaction.threshold = v;
                })
              }
            />
            <Text size="xs" c="dimmed" maw={560}>
              Shows up in Events as &quot;input (observed)&quot; or &quot;input ({codeFirst ? 'code' : 'hold'} asked)&quot;. Never blocks on its own.
            </Text>
          </Group>
        ) : (
          <Text size="xs" c="dimmed">
            Off: pointer and timing signals are not collected during challenges.
          </Text>
        )}
      </SectionCard>

      {(auto.mode === 'step_up' || inter.mode === 'step_up' || codeSteps.length > 1) && (
        <SectionCard
          title="Step-up challenge"
          description="Interactive extra check shown to visitors flagged by automated-browser or scripted-input detection."
          testId="hold-step"
        >
          <HoldTime stepUp={stepUp} codeSteps={codeSteps} onChange={onChange} />
        </SectionCard>
      )}

      <SectionCard
        title="Origin load backpressure"
        description="Automatically adds score points to incoming requests when your origin server slows down."
        rightSection={
          <Switch
            checked={lb.enabled}
            onChange={(e) => {
              const checked = e.currentTarget.checked;
              onChange((c) => {
                c.scoring.load_backpressure.enabled = checked;
              });
            }}
            label={lb.enabled ? 'On' : 'Off'}
          />
        }
      >
        {lb.enabled ? (
          <SimpleGrid cols={{ base: 1, sm: 4 }} spacing="md">
            <NumberInput
              label={<FieldLabel label="Slow response trigger" tip="Origin p95 response time (ms) that starts raising request scores." />}
              suffix=" ms"
              min={1}
              max={300000}
              value={lb.p95_latency_ms_trigger}
              onChange={(v) =>
                typeof v === 'number' &&
                onChange((c) => {
                  c.scoring.load_backpressure.p95_latency_ms_trigger = v;
                })
              }
            />
            <NumberInput
              label={<FieldLabel label="Max score bonus" tip="Maximum extra points added while the origin remains slow." />}
              min={1}
              max={100}
              value={lb.max_score_offset}
              onChange={(v) =>
                typeof v === 'number' &&
                onChange((c) => {
                  c.scoring.load_backpressure.max_score_offset = v;
                })
              }
            />
            <TextInput
              label={<FieldLabel label="Measurement window" tip="Rolling window for origin latency (for example 30s or 1m)." />}
              value={lb.window}
              onChange={(e) => {
                const v = e.currentTarget.value;
                onChange((c) => {
                  c.scoring.load_backpressure.window = v;
                });
              }}
            />
            <NumberInput
              label={<FieldLabel label="Min requests" tip="Minimum requests in the window before backpressure can engage." />}
              min={1}
              max={512}
              value={lb.min_samples}
              onChange={(v) =>
                typeof v === 'number' &&
                onChange((c) => {
                  c.scoring.load_backpressure.min_samples = v;
                })
              }
            />
          </SimpleGrid>
        ) : (
          <Text size="xs" c="dimmed">
            Off: slow origin responses do not raise visitor scores.
          </Text>
        )}
      </SectionCard>
    </div>
  );
}

function HoldTime({ stepUp, codeSteps, onChange }: { stepUp: StepUpConfig; codeSteps: CodeStepInfo[]; onChange: Props['onChange'] }) {
  const [lastCode, setLastCode] = useState(stepUp.code === 'off' ? 'digits' : stepUp.code);
  useEffect(() => {
    if (stepUp.code !== 'off') setLastCode(stepUp.code);
  }, [stepUp.code]);
  const set = (patch: Partial<StepUpConfig>) =>
    onChange((c) => {
      c.challenge.step_up = { ...stepUp, ...c.challenge.step_up, ...patch };
    });
  const codeFirst = stepUp.first === 'code';
  const codeStepLabel = (id: string) => codeSteps.find((s) => s.id === id)?.label ?? (id === 'digits' ? 'Six-digit code' : id);

  return (
    <Stack gap="sm" data-testid="hold-time">
      <div>
        <Text size="xs" fw={500} mb={4}>
          <FieldLabel
            label="First step"
            tip="Press & hold: accessible single button (falls back to a code if failed). Code: ask for a code right away."
          />
        </Text>
        <SegmentedControl
          data-testid="first-step"
          value={codeFirst ? 'code' : 'hold'}
          onChange={(v) => set(v === 'code' ? { first: 'code', code: stepUp.code === 'off' ? lastCode : stepUp.code } : { first: 'hold' })}
          data={[
            { label: 'Press & hold', value: 'hold' },
            { label: 'Code', value: 'code' },
          ]}
        />
      </div>
      {!codeFirst && (
        <Group align="flex-end" wrap="wrap" gap="md">
          <NumberInput
            label={<FieldLabel label="Hold duration (seconds)" tip="Server-verified press-and-hold time (1 to 5 seconds)." />}
            min={1}
            max={5}
            step={0.5}
            decimalScale={1}
            w={180}
            value={stepUp.hold_ms / 1000}
            onChange={(v) => typeof v === 'number' && v >= 1 && v <= 5 && set({ hold_ms: Math.round(v * 1000) })}
          />
          <Text size="xs" c="dimmed" maw={560}>
            Works with mouse, touch, keyboard (Space/Enter), and screen readers.
          </Text>
        </Group>
      )}
      <Group align="flex-end" wrap="wrap" gap="md">
        {!codeFirst && (
          <div>
            <Text size="xs" fw={500} mb={4}>
              <FieldLabel
                label="If hold fails"
                tip="Fall back to a code challenge, or block with HTTP 403."
              />
            </Text>
            <SegmentedControl
              data-testid="code-step"
              value={stepUp.code}
              onChange={(v) => set({ code: v })}
              data={[
                { label: codeSteps.length > 1 ? 'Code' : lastCode === 'digits' ? 'Six-digit code' : `Code: ${codeStepLabel(lastCode)}`, value: lastCode },
                { label: 'Block (403)', value: 'off' },
              ]}
            />
          </div>
        )}
        {stepUp.code !== 'off' && codeSteps.length > 1 && (
          <Select
            data-testid="code-style"
            label={<FieldLabel label="Code type" tip="Challenge shown at the code step (built-in or added by an add-on)." />}
            w={300}
            allowDeselect={false}
            data={codeSteps.map((c) => ({ value: c.id, label: c.label }))}
            value={stepUp.code}
            description={codeSteps.find((c) => c.id === stepUp.code)?.summary}
            renderOption={({ option }) => (
              <div>
                <Text size="sm">{option.label}</Text>
                <Text size="xs" c="dimmed">
                  {codeSteps.find((c) => c.id === option.value)?.summary}
                </Text>
              </div>
            )}
            onChange={(v) => v && set({ code: v })}
          />
        )}
        {stepUp.code !== 'off' && (
          <NumberInput
            label={<FieldLabel label="Max attempts" tip="Code tries allowed before returning HTTP 403 (1 to 5)." />}
            min={1}
            max={5}
            w={120}
            value={stepUp.code_attempts}
            onChange={(v) => typeof v === 'number' && v >= 1 && v <= 5 && set({ code_attempts: v })}
          />
        )}
      </Group>
    </Stack>
  );
}
