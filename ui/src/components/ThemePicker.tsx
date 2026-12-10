import { useState } from 'react';
import {
  ActionIcon,
  Box,
  Center,
  Group,
  Popover,
  SegmentedControl,
  Stack,
  Text,
  Tooltip,
  UnstyledButton,
  useComputedColorScheme,
  useMantineColorScheme,
} from '@mantine/core';
import {
  IconCheck,
  IconDeviceDesktop,
  IconMoon,
  IconPalette,
  IconSun,
} from '@tabler/icons-react';
import { THEME_PRESETS, ThemeId, getThemePreset } from '../themes';

interface ThemePickerProps {
  themeId: ThemeId;
  onThemeChange: (id: ThemeId) => void;
}

export function ThemePicker({ themeId, onThemeChange }: ThemePickerProps) {
  const [opened, setOpened] = useState(false);
  const { colorScheme, setColorScheme } = useMantineColorScheme();
  const computedScheme = useComputedColorScheme('dark', { getInitialValueInEffect: true });
  const activePreset = getThemePreset(themeId);

  return (
    <Group gap="xs" wrap="nowrap">
      <Tooltip label={`Switch to ${computedScheme === 'dark' ? 'light' : 'dark'} mode`} withArrow>
        <ActionIcon
          variant="default"
          size="lg"
          onClick={() => setColorScheme(computedScheme === 'dark' ? 'light' : 'dark')}
          aria-label="Toggle color scheme"
        >
          {computedScheme === 'dark' ? <IconSun size={18} /> : <IconMoon size={18} />}
        </ActionIcon>
      </Tooltip>

      <Popover opened={opened} onChange={setOpened} width={264} position="bottom-end" shadow="md" withArrow>
        <Popover.Target>
          <Tooltip label={`Theme: ${activePreset.name}`} disabled={opened} withArrow>
            <ActionIcon variant="default" size="lg" aria-label="Change theme" onClick={() => setOpened((o) => !o)}>
              <Box style={{ position: 'relative', display: 'inline-flex', alignItems: 'center' }}>
                <IconPalette size={18} />
                <Box
                  style={{
                    position: 'absolute',
                    right: -2,
                    bottom: -2,
                    width: 8,
                    height: 8,
                    borderRadius: '50%',
                    backgroundColor: activePreset.swatchAccent,
                    border: '1.5px solid var(--mantine-color-body)',
                  }}
                />
              </Box>
            </ActionIcon>
          </Tooltip>
        </Popover.Target>

        <Popover.Dropdown p="sm">
          <Stack gap="sm">
            <div>
              <Text size="xs" fw={600} c="dimmed" tt="uppercase" mb={6}>
                Mode
              </Text>
              <SegmentedControl
                fullWidth
                size="xs"
                value={colorScheme}
                onChange={(v) => setColorScheme(v as 'light' | 'dark' | 'auto')}
                data={[
                  {
                    value: 'light',
                    label: (
                      <Center style={{ gap: 5 }}>
                        <IconSun size={13} />
                        <span>Light</span>
                      </Center>
                    ),
                  },
                  {
                    value: 'dark',
                    label: (
                      <Center style={{ gap: 5 }}>
                        <IconMoon size={13} />
                        <span>Dark</span>
                      </Center>
                    ),
                  },
                  {
                    value: 'auto',
                    label: (
                      <Center style={{ gap: 5 }}>
                        <IconDeviceDesktop size={13} />
                        <span>System</span>
                      </Center>
                    ),
                  },
                ]}
              />
            </div>

            <div>
              <Text size="xs" fw={600} c="dimmed" tt="uppercase" mb={6}>
                Theme
              </Text>
              <Stack gap={4}>
                {THEME_PRESETS.map((preset) => {
                  const active = preset.id === themeId;
                  return (
                    <UnstyledButton
                      key={preset.id}
                      onClick={() => onThemeChange(preset.id)}
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        padding: '6px 8px',
                        borderRadius: 'var(--mantine-radius-sm)',
                        border: active
                          ? `1px solid ${preset.swatchAccent}`
                          : '1px solid transparent',
                        backgroundColor: active
                          ? 'var(--mantine-color-default-hover)'
                          : 'transparent',
                      }}
                    >
                      <Group gap="xs" wrap="nowrap">
                        <Box
                          style={{
                            width: 18,
                            height: 18,
                            borderRadius: '50%',
                            background: `linear-gradient(135deg, ${
                              computedScheme === 'dark' ? preset.swatchDark : preset.swatchLight
                            } 48%, ${preset.swatchAccent} 52%)`,
                            border: '1px solid var(--mantine-color-default-border)',
                          }}
                        />
                        <Text size="sm" fw={active ? 600 : 400}>
                          {preset.name}
                        </Text>
                      </Group>
                      {active && <IconCheck size={15} color={preset.swatchAccent} />}
                    </UnstyledButton>
                  );
                })}
              </Stack>
            </div>
          </Stack>
        </Popover.Dropdown>
      </Popover>
    </Group>
  );
}
