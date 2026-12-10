import { useState } from 'react';
import { ActionIcon, Badge, Button, Card, Code, Group, Stack, Text, ThemeIcon, Tooltip } from '@mantine/core';
import { IconInfoCircle, IconPlus, IconX } from '@tabler/icons-react';
import { formatAge } from '../api/client';
import { CatchAllHitSummary } from '../utils/catchAll';

const DISMISS_STORAGE_KEY = 'aegis-catchall-dismissed-v1';

function signatureFor(entry: CatchAllHitSummary): string {
  const hostKey = entry.hosts.map((h) => h.host).sort().join(',');
  return `${entry.route.name}|${hostKey}`;
}

function loadDismissed(): Record<string, true> {
  try {
    const raw = window.localStorage.getItem(DISMISS_STORAGE_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw) as unknown;
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, true>;
    }
  } catch {
    // Ignore storage errors
  }
  return {};
}

function saveDismissed(next: Record<string, true>): void {
  try {
    window.localStorage.setItem(DISMISS_STORAGE_KEY, JSON.stringify(next));
  } catch {
    // Ignore storage errors
  }
}

interface Props {
  hits: CatchAllHitSummary[];
  onAddHost: (host: string) => void;
  onReviewSites?: () => void;
}

export function CatchAllNotice({ hits, onAddHost, onReviewSites }: Props) {
  const [dismissed, setDismissed] = useState<Record<string, true>>(loadDismissed);

  const visible = hits.filter((entry) => !dismissed[signatureFor(entry)]);
  if (visible.length === 0) return null;

  const dismiss = (entry: CatchAllHitSummary) => {
    const next: Record<string, true> = { ...dismissed, [signatureFor(entry)]: true };
    setDismissed(next);
    saveDismissed(next);
  };

  return (
    <Stack gap="xs">
      {visible.map((entry) => {
        const { route, hosts } = entry;
        return (
          <Card
            key={route.name}
            withBorder
            padding="sm"
            style={{ borderLeft: '3px solid var(--mantine-primary-color-filled)' }}
          >
            <Group justify="space-between" align="flex-start" wrap="nowrap" gap="sm">
              <Group align="flex-start" wrap="nowrap" gap="sm" style={{ minWidth: 0 }}>
                <ThemeIcon size="sm" variant="light" radius="md" mt={2} style={{ flexShrink: 0 }}>
                  <IconInfoCircle size={15} />
                </ThemeIcon>
                <Stack gap={6} style={{ minWidth: 0 }}>
                  <Group gap="xs" wrap="wrap" align="center">
                    <Text size="sm" fw={600}>
                      Unassigned domains hitting catch-all <Code>{route.name}</Code>
                    </Text>
                    <Badge size="xs" variant="light" color="gray">
                      {route.requests.toLocaleString()} req since start
                    </Badge>
                  </Group>
                  <Text size="xs" c="dimmed">
                    Domains without a dedicated site above <Code>{route.name}</Code> fall through to this catch-all route. Add a site to manage
                    one separately, or dismiss this notice if the catch-all is intentional.
                  </Text>
                  <Group gap="xs" wrap="wrap" mt={2}>
                    {hosts.length > 0 ? (
                      hosts.map((h) => (
                        <Tooltip
                          key={h.host}
                          label={`${h.events.toLocaleString()} recent event${h.events === 1 ? '' : 's'} (last seen ${formatAge(h.lastSeenAt)}). Click to add a dedicated site.`}
                          withArrow
                        >
                          <Button
                            size="compact-xs"
                            variant="light"
                            leftSection={<IconPlus size={12} />}
                            onClick={() => onAddHost(h.host)}
                          >
                            Add {h.host}
                          </Button>
                        </Tooltip>
                      ))
                    ) : onReviewSites ? (
                      <Button size="compact-xs" variant="light" onClick={onReviewSites}>
                        Review sites
                      </Button>
                    ) : null}
                  </Group>
                </Stack>
              </Group>

              <Tooltip label="Dismiss for these domains (reappears if a new domain hits this catch-all)" withArrow>
                <ActionIcon
                  size="sm"
                  variant="subtle"
                  color="gray"
                  aria-label={`Dismiss catch-all notice for ${route.name}`}
                  onClick={() => dismiss(entry)}
                >
                  <IconX size={14} />
                </ActionIcon>
              </Tooltip>
            </Group>
          </Card>
        );
      })}
    </Stack>
  );
}
