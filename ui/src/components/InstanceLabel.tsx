import { Badge, Group, Stack, Text, Tooltip } from '@mantine/core';

const ENV_COLORS: Record<string, string> = { prod: 'red', staging: 'orange', dev: 'blue', test: 'grape' };

/** What to call this Aegis: the operator's name for it, else its domains, else the address it is opened at. */
export function instanceLabel(name: string | undefined, domains: string[] | undefined, host: string): string {
  if (name) return name;
  if (!domains || domains.length === 0) return host;
  return domains.length === 1 ? domains[0] : `${domains[0]} +${domains.length - 1}`;
}

/** The environment badge plus the name, so a wrong-server mistake is easy to spot. */
export function InstanceLabel({
  name,
  env,
  domains,
  host,
}: {
  name?: string;
  env?: string;
  /** The protected domains once signed in; undefined before login, when they are not known. */
  domains?: string[];
  host: string;
}) {
  const label = instanceLabel(name, domains, host);
  const tip = (
    <Stack gap={2}>
      <Text size="xs">Console address: {host}</Text>
      {domains === undefined ? null : domains.length > 0 ? (
        <>
          <Text size="xs" fw={600}>Protects:</Text>
          {domains.map((d) => (
            <Text key={d} size="xs">{d}</Text>
          ))}
        </>
      ) : (
        <Text size="xs">No domains set up yet.</Text>
      )}
    </Stack>
  );
  return (
    <Group gap={6} wrap="nowrap">
      {env && (
        <Badge size="sm" color={ENV_COLORS[env] ?? 'gray'} variant="filled" tt="uppercase">
          {env}
        </Badge>
      )}
      <Tooltip label={tip} withArrow multiline>
        <Badge size="lg" variant="light" color="gray" tt="none" style={{ maxWidth: 260 }}>
          {label}
        </Badge>
      </Tooltip>
    </Group>
  );
}
