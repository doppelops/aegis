import { Code, SegmentedControl, Stack, Text } from '@mantine/core';
import { AegisConfig } from '../../api/configTypes';
import { SettingRow } from '../../components/ui';

const PRESET = 'datacenter-challenge';

interface Props {
  draft: AegisConfig;
  onChange: (updater: (c: AegisConfig) => void) => void;
  /** Names of allowed IP lists (verified crawlers and custom allow lists) that bypass datacenter challenges. */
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

/**
 * Per-profile action for cloud/datacenter IP addresses: tag & score (+15) or challenge with Proof-of-Work.
 */
export function DatacenterAction({ draft, onChange, safelisted }: Props) {
  const wba = draft.web_bot_auth;
  const signedBots = wba?.enabled && wba.skip_datacenter_challenge ? (wba.directories ?? []).map((d) => d.name) : [];
  const stillAllowed = [
    ...(safelisted.length > 0 ? [`allowed IP lists (${safelisted.join(', ')})`] : []),
    ...(signedBots.length > 0 ? [`verified signed bots (${signedBots.join(', ')})`] : []),
  ];

  const setChallenge = (profile: string, challenge: boolean) => {
    onChange((c) => {
      if (!c.policies) c.policies = { profiles: {} };
      if (!c.policies.profiles) c.policies.profiles = {};
      const prof = c.policies.profiles[profile] ?? { presets: [], rules: [] };
      const cur = prof.presets ?? [];
      prof.presets = challenge ? Array.from(new Set([...cur, PRESET])) : cur.filter((p) => p !== PRESET);
      c.policies.profiles[profile] = prof;
    });
  };

  return (
    <Stack gap="xs">
      <div>
        <Text size="sm" fw={600}>
          Action for cloud &amp; datacenter IPs (per profile)
        </Text>
        <Text size="xs" c="dimmed" mt={2}>
          Tag &amp; Score adds +15 points and labels events. Challenge (PoW) requires visitors from cloud networks to solve a browser check.
        </Text>
        <Text size="xs" c="dimmed" mt={2}>
          {stillAllowed.length > 0
            ? `Always bypassed by: ${stillAllowed.join('; ')}.`
            : 'No allowed bot lists are on yet, so search crawlers running in cloud networks will be challenged too.'}
        </Text>
      </div>
      <div className="aegis-setting-list">
        {profilesInUse(draft).map(({ profile, sites }) => {
          const on = (draft.policies?.profiles?.[profile]?.presets ?? []).includes(PRESET);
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
                  value={on ? 'challenge' : 'score'}
                  onChange={(v) => setChallenge(profile, v === 'challenge')}
                  data={[
                    { value: 'score', label: 'Tag & Score (+15)' },
                    { value: 'challenge', label: 'Challenge (PoW)' },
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
