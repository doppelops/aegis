import {
  CSSVariablesResolver,
  Card,
  MantineColorsTuple,
  Table,
  Tabs,
  createTheme,
} from '@mantine/core';

export type ThemeId = 'slate' | 'obsidian' | 'midnight' | 'emerald' | 'amethyst';

export interface ThemePreset {
  id: ThemeId;
  name: string;
  primaryColor: 'indigo' | 'cyan' | 'blue' | 'teal' | 'violet';
  swatchAccent: string;
  swatchDark: string;
  swatchLight: string;
  darkColors: MantineColorsTuple;
  lightBody: string;
  lightShell: string;
  lightSurface: string;
  lightBorder: string;
  lightSubtle: string;
}

export const THEME_PRESETS: ThemePreset[] = [
  {
    id: 'slate',
    name: 'Slate',
    primaryColor: 'indigo',
    swatchAccent: '#6366f1',
    swatchDark: '#0f172a',
    swatchLight: '#e2e8f4',
    darkColors: [
      '#f1f5f9', // 0: primary text
      '#cbd5e1', // 1: secondary text
      '#94a3b8', // 2: dimmed text
      '#64748b', // 3: muted / placeholders
      '#334155', // 4: borders
      '#243044', // 5: hover / subtle fills
      '#172033', // 6: cards / inputs
      '#0f172a', // 7: page canvas
      '#0b1120', // 8: deep inset
      '#070c18', // 9: deepest
    ],
    lightBody: '#eef2f9',
    lightShell: '#e2e8f4',
    lightSurface: '#ffffff',
    lightBorder: '#cbd5e1',
    lightSubtle: '#e2e8f0',
  },
  {
    id: 'obsidian',
    name: 'Obsidian',
    primaryColor: 'cyan',
    swatchAccent: '#06b6d4',
    swatchDark: '#09090b',
    swatchLight: '#e4e5e9',
    darkColors: [
      '#fafafa',
      '#d4d4d8',
      '#a1a1aa',
      '#71717a',
      '#2e2e34',
      '#1f1f24',
      '#141418',
      '#09090b',
      '#050507',
      '#020203',
    ],
    lightBody: '#f1f2f4',
    lightShell: '#e4e5e9',
    lightSurface: '#ffffff',
    lightBorder: '#d1d5db',
    lightSubtle: '#e5e7eb',
  },
  {
    id: 'midnight',
    name: 'Midnight',
    primaryColor: 'blue',
    swatchAccent: '#3b82f6',
    swatchDark: '#0a1122',
    swatchLight: '#dbe7fd',
    darkColors: [
      '#eff6ff',
      '#c7d7f5',
      '#8fa7d4',
      '#5c73a1',
      '#283b60',
      '#1b2a47',
      '#121d33',
      '#0a1122',
      '#070c18',
      '#040811',
    ],
    lightBody: '#e8f0fe',
    lightShell: '#dbe7fd',
    lightSurface: '#ffffff',
    lightBorder: '#bfd4f8',
    lightSubtle: '#dce8fc',
  },
  {
    id: 'emerald',
    name: 'Emerald',
    primaryColor: 'teal',
    swatchAccent: '#14b8a6',
    swatchDark: '#0a1516',
    swatchLight: '#d5efe8',
    darkColors: [
      '#ecfdf5',
      '#bfe3dc',
      '#86b2aa',
      '#567f78',
      '#254242',
      '#193031',
      '#112224',
      '#0a1516',
      '#071011',
      '#040a0b',
    ],
    lightBody: '#e7f6f2',
    lightShell: '#d5efe8',
    lightSurface: '#ffffff',
    lightBorder: '#b2dfd4',
    lightSubtle: '#d8f1ea',
  },
  {
    id: 'amethyst',
    name: 'Amethyst',
    primaryColor: 'violet',
    swatchAccent: '#8b5cf6',
    swatchDark: '#100d1c',
    swatchLight: '#e4ddfc',
    darkColors: [
      '#f5f3ff',
      '#d4ccf2',
      '#a498cc',
      '#71659c',
      '#362d54',
      '#251f3d',
      '#19152b',
      '#100d1c',
      '#0b0914',
      '#07050d',
    ],
    lightBody: '#f0ecfd',
    lightShell: '#e4ddfc',
    lightSurface: '#ffffff',
    lightBorder: '#cfc2f6',
    lightSubtle: '#e6e0fb',
  },
];

const STORAGE_KEY = 'aegis-console-theme';

export function loadSavedTheme(): ThemeId {
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY) as ThemeId | null;
    if (saved && THEME_PRESETS.some((t) => t.id === saved)) return saved;
  } catch {
    // Ignore storage errors
  }
  return 'slate';
}

export function saveTheme(id: ThemeId): void {
  try {
    window.localStorage.setItem(STORAGE_KEY, id);
  } catch {
    // Ignore storage errors
  }
}

export function getThemePreset(id: ThemeId): ThemePreset {
  return THEME_PRESETS.find((t) => t.id === id) ?? THEME_PRESETS[0];
}

export function buildMantineTheme(preset: ThemePreset) {
  return createTheme({
    primaryColor: preset.primaryColor,
    defaultRadius: 'md',
    fontFamily: 'Inter, -apple-system, BlinkMacSystemFont, Segoe UI, Roboto, sans-serif',
    fontFamilyMonospace: 'JetBrains Mono, ui-monospace, SFMono-Regular, Menlo, monospace',
    headings: {
      fontWeight: '600',
    },
    colors: {
      dark: preset.darkColors,
    },
    components: {
      Card: Card.extend({
        defaultProps: {
          radius: 'md',
        },
        styles: {
          root: {
            backgroundColor: 'var(--aegis-surface)',
          },
        },
      }),
      Table: Table.extend({
        defaultProps: {
          verticalSpacing: 'sm',
          horizontalSpacing: 'sm',
        },
      }),
      Tabs: Tabs.extend({
        defaultProps: {
          variant: 'outline',
        },
      }),
    },
  });
}

export function buildCssVariablesResolver(preset: ThemePreset): CSSVariablesResolver {
  return () => ({
    variables: {},
    light: {
      '--mantine-color-body': preset.lightBody,
      '--mantine-color-default-border': preset.lightBorder,
      '--mantine-color-default-hover': preset.lightSubtle,
      '--aegis-surface': preset.lightSurface,
      '--aegis-shell': preset.lightShell,
    },
    dark: {
      '--mantine-color-body': preset.darkColors[7],
      '--mantine-color-default-border': preset.darkColors[4],
      '--mantine-color-default-hover': preset.darkColors[5],
      '--aegis-surface': preset.darkColors[6],
      '--aegis-shell': preset.darkColors[8],
    },
  });
}
