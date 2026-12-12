import {
  Badge,
  Card,
  Divider,
  Group,
  MultiSelect,
  NumberInput,
  Progress,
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
import { api } from '../../api/client';
import { AegisConfig } from '../../api/configTypes';
import { FieldLabel } from '../../components/FieldLabel';

interface Props {
  draft: AegisConfig;
  onChange: (updater: (c: AegisConfig) => void) => void;
}

export function ScoringPanel({ draft, onChange }: Props) {
  // How many challenges fired in the last 24 hours (null until known, or if the summary is unavailable).
  const [issued, setIssued] = useState<number | null>(null);
  useEffect(() => {
    const controller = new AbortController();
    api
      .getEventSummary({ since: new Date(Date.now() - 24 * 3600_000).toISOString() }, controller.signal)
      .then((s) => setIssued(s.web.challenged))
      .catch(() => setIssued(null));
    return () => controller.abort();
  }, []);
  const th = draft.scoring.thresholds;
  const pow = draft.scoring.pow_difficulty;
  const lb = draft.scoring.load_backpressure;
  const ch = draft.challenge;
  const argon = ch.pow ?? {};
  const auto = ch.automation ?? { mode: 'off' as const, threshold: 80 };
  const defaultKindOptions = [
    { value: 'pow-sha256', label: 'SHA-256 Proof-of-Work' },
    { value: 'pow-argon2id', label: 'Argon2id Proof-of-Work (WASM)' },
    { value: 'metarefresh', label: 'MetaRefresh' },
  ];

  const scale = Math.max(100, th.deny + 10);
  const pct = (n: number) => Math.max(0, (n / scale) * 100);

  return (
    <Stack gap="md">
      <Card withBorder padding="md">
        <Group justify="space-between" align="center" wrap="wrap" gap="sm">
          <div>
            <Text fw={600}>Global enforcement mode</Text>
            <Text size="xs" c="dimmed">
              Default mode for all sites unless overridden by a site or profile. Watch only logs decisions without blocking.
            </Text>
          </div>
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
            color={draft.server.enforcement === 'enforce' ? 'indigo' : 'yellow'}
          />
        </Group>
      </Card>

      <Card withBorder padding="md">
        <Stack gap="md">
          <Group justify="space-between" align="flex-start" wrap="wrap" gap="xs">
            <div>
              <Text fw={600}>Score thresholds</Text>
              <Text size="xs" c="dimmed">
                Requests collect points from IP lists, rate limits, and rules. Higher scores trigger stronger checks.
              </Text>
            </div>
            <Group gap="xs" wrap="wrap">
              <Badge color="teal" variant="light">
                0 to {th.metarefresh - 1} Allow
              </Badge>
              {th.metarefresh < th.pow && (
                <Badge color="yellow" variant="light">
                  {th.metarefresh} to {th.pow - 1} MetaRefresh
                </Badge>
              )}
              {th.pow < th.deny && (
                <Badge color="orange" variant="light">
                  {th.pow} to {th.deny - 1} PoW
                </Badge>
              )}
              <Badge color="red" variant="light">
                {th.deny}+ Deny
              </Badge>
            </Group>
          </Group>

          <Progress.Root size="lg" radius="sm">
            <Progress.Section value={pct(th.metarefresh)} color="teal" />
            <Progress.Section value={pct(th.pow - th.metarefresh)} color="yellow" />
            <Progress.Section value={pct(th.deny - th.pow)} color="orange" />
            <Progress.Section value={pct(scale - th.deny)} color="red" />
          </Progress.Root>

          <SimpleGrid cols={{ base: 1, sm: 3 }} spacing="md">
            <NumberInput
              label={<FieldLabel label="MetaRefresh" tip="Score that triggers a lightweight no-JavaScript redirect check." />}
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
              label={<FieldLabel label="Proof-of-Work" tip="Score that triggers a browser SHA-256 work challenge." />}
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
              label={<FieldLabel label="Hard deny" tip="Score that returns HTTP 403 immediately without a challenge." />}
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
      </Card>

      <Card withBorder padding="md">
        <Stack gap="md">
          <div>
            <Text fw={600}>Challenges &amp; pass cookie</Text>
            <Text size="xs" c="dimmed">
              Controls Proof-of-Work difficulty scaling, non-browser handling, and how solved pass cookies stay bound to a visitor.
            </Text>
          </div>

          <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="lg">
            <div>
              <Group justify="space-between" mb={4}>
                <Text size="sm" fw={500}>
                  <FieldLabel label="Minimum PoW" tip="Leading zero bits required at the start of the PoW score range." />
                </Text>
                <Badge color="orange" variant="light">
                  {pow.min} bits
                </Badge>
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
                  <FieldLabel label="Maximum PoW" tip="Leading zero bits required near the hard-deny threshold." />
                </Text>
                <Badge color="red" variant="light">
                  {pow.max} bits
                </Badge>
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
              label={<FieldLabel label="Default challenge" tip="Challenge served when a rule or test triggers a challenge directly." />}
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
                  label="Non-browser action"
                  tip="Response sent to scripts and API clients without Accept: text/html when a challenge is required."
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
              label={<FieldLabel label="Pass cookie TTL" tip="How long a solved pass cookie stays valid, such as 6h or 24h." />}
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
                label="Cookie binding"
                tip="Visitor attributes hashed into the pass cookie to stop cookie sharing across scraper farms."
              />
            }
            data={[
              { value: 'ip_prefix', label: 'IP subnet (/24 IPv4, /56 IPv6)' },
              { value: 'ua', label: 'User-Agent' },
              { value: 'ja4', label: 'TLS JA4 fingerprint' },
              { value: 'asn', label: 'ASN' },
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
                      label="WebAssembly fallback"
                      tip="What happens when a visitor has WebAssembly disabled. Reject stops scrapers from bypassing Argon2id; fallback modes let those visitors solve SHA-256 instead."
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
                  label={
                    <FieldLabel
                      label="Argon2id bits"
                      tip="Leading zero bits required (1 to 12). Default 4 takes ~16 hashes."
                    />
                  }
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
                  label={
                    <FieldLabel
                      label="Memory (KiB)"
                      tip="Memory per hash for both browser and server check (1024 to 16384 KiB). Default 4096 = 4 MiB."
                    />
                  }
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
                  label={<FieldLabel label="Passes" tip="Argon2id time cost iterations over memory (1 to 4)." />}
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
                  label={
                    <FieldLabel
                      label="Max concurrent checks"
                      tip="Concurrent Argon2id checks allowed on /verify (0 = CPU count up to 4). Extra requests get HTTP 503."
                    />
                  }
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
                  label={
                    <FieldLabel
                      label="Verify rate limit (/min)"
                      tip="Max /verify submissions allowed per client IP (or /64 IPv6 subnet) per minute (1 to 600)."
                    />
                  }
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
      </Card>

      <Card withBorder padding="md">
        <Stack gap="md">
          <Group justify="space-between" align="flex-start" wrap="wrap" gap="sm">
            <div>
              <Text fw={600}>Automated-browser detection</Text>
              <Text size="xs" c="dimmed">
                Checks proof-of-work answers for signs of stock automation tools (Playwright, Puppeteer, Selenium). Start in Observe to inspect traffic before blocking.
              </Text>
              {issued === 0 && (
                <Text size="xs" c="orange" mt={4} data-testid="hint-headless-scoring">
                  Headless checks only run when a visitor solves a challenge: 0 runs so far because no challenges have fired yet (last 24 hours).
                </Text>
              )}
            </div>
            <div>
              <Text size="xs" fw={500} mb={4}>
                <FieldLabel
                  label="Check mode"
                  tip="Off skips browser checks. Observe lets matching visitors through while counting and tagging events. Enforce rejects matching answers with HTTP 403."
                />
              </Text>
              <SegmentedControl
                value={auto.mode}
                onChange={(v) =>
                  onChange((c) => {
                    c.challenge.automation = c.challenge.automation ?? { mode: 'off', threshold: 80 };
                    c.challenge.automation.mode = v as 'off' | 'observe' | 'enforce';
                  })
                }
                data={[
                  { label: 'Off', value: 'off' },
                  { label: 'Observe', value: 'observe' },
                  { label: 'Enforce', value: 'enforce' },
                ]}
                color={auto.mode === 'enforce' ? 'red' : auto.mode === 'observe' ? 'yellow' : 'gray'}
              />
            </div>
          </Group>
          {auto.mode !== 'off' && (
            <Group align="flex-end" wrap="wrap" gap="md">
              <NumberInput
                label={
                  <FieldLabel
                    label="Detection threshold"
                    tip="Strong signs like navigator.webdriver, HeadlessChrome, or driver globals score 100 each; weaker signs like an empty window size score 40 each. Default 80 triggers on any strong sign or two weak signs."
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
                Catches stock automation tools that do not hide. Clients that forge browser signals still pass.
              </Text>
            </Group>
          )}
        </Stack>
      </Card>

      <Card withBorder padding="md">
        <Stack gap="md">
          <Group justify="space-between" align="center" wrap="wrap" gap="sm">
            <div>
              <Text fw={600}>Origin load backpressure</Text>
              <Text size="xs" c="dimmed">
                Raises request scores automatically when origin p95 response time spikes.
              </Text>
            </div>
            <Switch
              checked={lb.enabled}
              onChange={(e) => {
                const checked = e.currentTarget.checked;
                onChange((c) => {
                  c.scoring.load_backpressure.enabled = checked;
                });
              }}
              size="md"
              label={lb.enabled ? 'Enabled' : 'Disabled'}
            />
          </Group>
          {lb.enabled && (
            <SimpleGrid cols={{ base: 1, sm: 4 }} spacing="md">
              <NumberInput
                label={<FieldLabel label="p95 trigger" tip="Origin p95 latency in milliseconds that starts adding score offset." />}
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
                label={<FieldLabel label="Max score offset" tip="Highest score bonus added while the origin stays slow." />}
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
                label={<FieldLabel label="Window" tip="Rolling time window used to measure origin latency, such as 30s or 1m." />}
                value={lb.window}
                onChange={(e) => {
                  const v = e.currentTarget.value;
                  onChange((c) => {
                    c.scoring.load_backpressure.window = v;
                  });
                }}
              />
              <NumberInput
                label={<FieldLabel label="Min samples" tip="Minimum requests in the window before backpressure can trigger." />}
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
          )}
        </Stack>
      </Card>
    </Stack>
  );
}
