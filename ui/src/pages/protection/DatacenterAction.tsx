import { Alert, Code, SegmentedControl, Stack, Text } from '@mantine/core';
import { IconAlertTriangle } from '@tabler/icons-react';
import { AegisConfig } from '../../api/configTypes';
import { SettingRow } from '../../components/ui';

const CHALLENGE_PRESET = 'datacenter-challenge';
const DENY_PRESET = 'datacenter-deny';

type DatacenterMode = 'score' | 'challenge' | 'deny';

interface Props {
  draft: AegisConfig;
  onChange: (updater: (c: AegisConfig) => void) => void;
  /** Names of allowed IP lists (verified crawlers and custom allow lists) that bypass datacenter actions. */
  safelisted: string[];
}

/** Profiles actively used by routes ("default" when a route names none). */
function profilesInUse(draft: AegisConfig): { profile: string; sites: string[] }[] {
  const byProfile = new Map<string, string[]>();
  for (const r of draft.server?.proxy?.routes ?? []) {
    const profile = r.profile || 'default';
    byProfile.set(profile, [...(byProfile.get(profile) ?? []), r.display_name || r.name]);
  }
  if (byProfile.size === 0) byProfile.set('default', []);
  return [...byProfile.entries()].map(([profile, sites]) => ({ profile, sites })).sort((a, b) => a.profile.localeCompare(b.profile));
}

function modeFor(presets: string[]): DatacenterMode {
  if (presets.includes(DENY_PRESET)) return 'deny';
  if (presets.includes(CHALLENGE_PRESET)) return 'challenge';
  return 'score';
}

/**
 * Per-profile action for cloud/datacenter IP addresses: tag & score (+15), challenge with Proof-of-Work, or block (403).
 */
export function DatacenterAction({ draft, onChange, safelisted }: Props) {
  const wba = draft.web_bot_auth;
  const signedBots = wba?.enabled && wba.skip_datacenter_challenge ? (wba.directories ?? []).map((d) => d.name) : [];
  const stillAllowed = [
    ...(safelisted.length > 0 ? [`allowed IP lists (${safelisted.join(', ')})`] : []),
    ...(signedBots.length > 0 ? [`verified signed bots (${signedBots.join(', ')})`] : []),
  ];

  const setMode = (profile: string, mode: DatacenterMode) => {
    onChange((c) => {
      if (!c.policies) c.policies = { profiles: {} };
      if (!c.policies.profiles) c.policies.profiles = {};
      const prof = c.policies.profiles[profile] ?? { presets: [], rules: [] };
      const cleaned = (prof.presets ?? []).filter((p) => p !== CHALLENGE_PRESET && p !== DENY_PRESET);
      if (mode === 'challenge') cleaned.push(CHALLENGE_PRESET);
      else if (mode === 'deny') cleaned.push(DENY_PRESET);
      prof.presets = cleaned;
      c.policies.profiles[profile] = prof;
    });
  };

  const profiles = profilesInUse(draft);
  const anyDeny = profiles.some(({ profile }) => modeFor(draft.policies?.profiles?.[profile]?.presets ?? []) === 'deny');

  return (
    <Stack gap="xs">
      <div>
        <Text size="sm" fw={600}>
          Action for cloud &amp; datacenter IPs (per profile)
        </Text>
        <Text size="xs" c="dimmed" mt={2}>
          Tag &amp; Score adds +15 points and labels events. Challenge (PoW) asks cloud visitors for a browser check (recommended if real visitors use VPNs, privacy relays, or corporate proxies). Block (403) denies non-safelisted cloud IPs outright.
        </Text>
        {stillAllowed.length > 0 ? (
          <Text size="xs" c="dimmed" mt={2}>
            Always bypassed by: {stillAllowed.join('; ')}.
          </Text>
        ) : anyDeny ? (
          <Alert color="red" variant="light" mt="xs" p="xs" icon={<IconAlertTriangle size={16} />}>
            <Text size="xs">
              Block (403) will also refuse Google, Bing, and other search crawlers running in cloud networks: turn on the verified crawler lists above first.
            </Text>
          </Alert>
        ) : (
          <Text size="xs" c="dimmed" mt={2}>
            No allowed bot lists are on yet, so search crawlers running in cloud networks will be affected too.
          </Text>
        )}
      </div>
      <div className="aegis-setting-list">
        {profiles.map(({ profile, sites }) => {
          const mode = modeFor(draft.policies?.profiles?.[profile]?.presets ?? []);
          return (
            <SettingRow
              key={profile}
              label={
                <>
                  Profile <Code>{profile}</Code>
                </>
              }
              description={sites.length > 0 ? `Routes: ${sites.join(', ')}` : 'No route uses this profile yet.'}
              control={
                <SegmentedControl
                  size="xs"
                  data-testid={`datacenter-action-${profile}`}
                  value={mode}
                  onChange={(v) => setMode(profile, v as DatacenterMode)}
                  data={[
                    { value: 'score', label: 'Tag & Score (+15)' },
                    { value: 'challenge', label: 'Challenge (PoW)' },
                    { value: 'deny', label: 'Block (403)' },
                  ]}
                />
              }
            />
          );
        })}
      </div>
    </Stack>
  );
}
