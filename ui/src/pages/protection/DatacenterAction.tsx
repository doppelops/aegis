import { Code, Group, Paper, SegmentedControl, Stack, Text } from '@mantine/core';
import { AegisConfig } from '../../api/configTypes';

const PRESET = 'datacenter-challenge';

interface Props {
  draft: AegisConfig;
  onChange: (updater: (c: AegisConfig) => void) => void;
  /** Names of the safelisted lists (verified crawlers and your own safelists) that stay allowed. */
  safelisted: string[];
}

/** The profiles sites actually use, each with the sites on it ("default" when a site names none). */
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
 * Datacenter action: tag and score datacenter addresses, or send them to Proof-of-Work. The choice is
 * a policy preset on a profile, so it is set per profile, for the profiles the sites really use.
 */
export function DatacenterAction({ draft, onChange, safelisted }: Props) {
  // Verified signed bots are left alone too when Web Bot Auth is on and the operator opted in.
  const wba = draft.web_bot_auth;
  const signedBots = wba?.enabled && wba.skip_datacenter_challenge ? (wba.directories ?? []).map((d) => d.name) : [];
  const stillAllowed = [
    ...(safelisted.length > 0 ? [`addresses on your safelists (${safelisted.join(', ')})`] : []),
    ...(signedBots.length > 0 ? [`verified signed bots from ${signedBots.join(', ')}`] : []),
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
    <Paper withBorder p="sm" radius="md">
      <Stack gap="xs">
        <div>
          <Text size="sm" fw={600}>
            Datacenter action
          </Text>
          <Text size="xs" c="dimmed">
            Set per profile, because each site follows the profile it uses. &quot;Tag &amp; Score&quot; only tags datacenter addresses on the
            Protection Monitor; &quot;Challenge (PoW)&quot; adds the <Code>{PRESET}</Code> policy preset to that profile.
          </Text>
          <Text size="xs" c="dimmed">
            {stillAllowed.length > 0
              ? `Still allowed: ${stillAllowed.join('; ')}.`
              : 'No safelist is turned on, so a crawler hosted in a datacenter would be challenged too. Turn on Verified crawlers above to keep them allowed.'}
          </Text>
        </div>
        {profilesInUse(draft).map(({ profile, sites }) => {
          const on = (draft.policies?.profiles?.[profile]?.presets ?? []).includes(PRESET);
          return (
            <Group key={profile} justify="space-between" align="center" wrap="wrap" gap="sm">
              <div>
                <Text size="sm">
                  Profile <Code>{profile}</Code>
                </Text>
                <Text size="xs" c="dimmed">
                  {sites.length > 0 ? `Routes: ${sites.join(', ')}` : 'No route uses this profile yet.'}
                </Text>
              </div>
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
            </Group>
          );
        })}
      </Stack>
    </Paper>
  );
}
