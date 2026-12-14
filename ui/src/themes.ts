import {
  Alert,
  Badge,
  Button,
  CSSVariablesResolver,
  Card,
  MantineColorsTuple,
  MultiSelect,
  NumberInput,
  Paper,
  SegmentedControl,
  Select,
  Slider,
  Table,
  Tabs,
  TagsInput,
  TextInput,
  createTheme,
} from '@mantine/core';

export type ThemeId = 'slate' | 'obsidian' | 'midnight' | 'emerald' | 'amethyst';

export interface ThemePreset {
  id: ThemeId;
  name: string;
  primaryColor: 'blue' | 'cyan' | 'indigo' | 'teal' | 'violet';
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

// Restrained, enterprise-calibrated semantic palettes (desaturated vs Mantine's bright defaults).
const SLATE_GRAY: MantineColorsTuple = [
  '#f8fafc',
  '#f1f5f9',
  '#e2e8f0',
  '#cbd5e1',
  '#94a3b8',
  '#64748b',
  '#475569',
  '#334155',
  '#1e293b',
  '#0f172a',
];

const PRECISION_BLUE: MantineColorsTuple = [
  '#eff6ff',
  '#dbeafe',
  '#bfdbfe',
  '#93c5fd',
  '#60a5fa',
  '#3b82f6',
  '#2563eb',
  '#1d4ed8',
  '#1e40af',
  '#1e3a8a',
];

const MUTED_TEAL: MantineColorsTuple = [
  '#f0fdfa',
  '#ccfbf1',
  '#99f6e4',
  '#5eead4',
  '#2dd4bf',
  '#14b8a6',
  '#0f766e',
  '#115e59',
  '#134e4a',
  '#042f2e',
];

const MUTED_AMBER: MantineColorsTuple = [
  '#fffbeb',
  '#fef3c7',
  '#fde68a',
  '#fcd34d',
  '#f59e0b',
  '#d97706',
  '#b45309',
  '#92400e',
  '#78350f',
  '#451a03',
];

const MUTED_CRIMSON: MantineColorsTuple = [
  '#fef2f2',
  '#fee2e2',
  '#fecaca',
  '#fca5a5',
  '#f87171',
  '#ef4444',
  '#dc2626',
  '#b91c1c',
  '#991b1b',
  '#7f1d1d',
];

export const THEME_PRESETS: ThemePreset[] = [
  {
    id: 'slate',
    name: 'Slate',
    primaryColor: 'blue',
    swatchAccent: '#2563eb',
    swatchDark: '#0b0f17',
    swatchLight: '#f6f7f9',
    darkColors: [
      '#e2e8f0', // 0: primary text
      '#cbd5e1', // 1: secondary text
      '#94a3b8', // 2: dimmed text
      '#64748b', // 3: muted / placeholders
      '#242d3d', // 4: hairline borders
      '#1a2230', // 5: hover / subtle fills
      '#121822', // 6: cards / inputs
      '#0b0f17', // 7: page canvas
      '#0e131c', // 8: shell / sidebar
      '#070a10', // 9: deepest
    ],
    lightBody: '#f6f7f9',
    lightShell: '#ffffff',
    lightSurface: '#ffffff',
    lightBorder: '#e2e8f0',
    lightSubtle: '#f1f5f9',
  },
  {
    id: 'obsidian',
    name: 'Obsidian',
    primaryColor: 'blue',
    swatchAccent: '#18181b',
    swatchDark: '#09090b',
    swatchLight: '#f4f4f5',
    darkColors: [
      '#f4f4f5',
      '#d4d4d8',
      '#a1a1aa',
      '#71717a',
      '#27272a',
      '#1f1f23',
      '#131316',
      '#09090b',
      '#0d0d10',
      '#040406',
    ],
    lightBody: '#f4f4f5',
    lightShell: '#ffffff',
    lightSurface: '#ffffff',
    lightBorder: '#e4e4e7',
    lightSubtle: '#f4f4f5',
  },
  {
    id: 'midnight',
    name: 'Midnight',
    primaryColor: 'blue',
    swatchAccent: '#1d4ed8',
    swatchDark: '#0a1122',
    swatchLight: '#f1f5fb',
    darkColors: [
      '#eff6ff',
      '#c7d7f5',
      '#8fa7d4',
      '#5c73a1',
      '#233454',
      '#182640',
      '#111b30',
      '#0a1122',
      '#0d1528',
      '#040811',
    ],
    lightBody: '#f1f5fb',
    lightShell: '#ffffff',
    lightSurface: '#ffffff',
    lightBorder: '#d8e2f0',
    lightSubtle: '#ebf1fa',
  },
  {
    id: 'emerald',
    name: 'Emerald',
    primaryColor: 'teal',
    swatchAccent: '#0f766e',
    swatchDark: '#0a1516',
    swatchLight: '#f2f7f6',
    darkColors: [
      '#ecfdf5',
      '#bfe3dc',
      '#86b2aa',
      '#567f78',
      '#203838',
      '#16292a',
      '#101f20',
      '#0a1516',
      '#0c191a',
      '#040a0b',
    ],
    lightBody: '#f2f7f6',
    lightShell: '#ffffff',
    lightSurface: '#ffffff',
    lightBorder: '#d5e4e1',
    lightSubtle: '#e9f2f0',
  },
  {
    id: 'amethyst',
    name: 'Amethyst',
    primaryColor: 'indigo',
    swatchAccent: '#4f46e5',
    swatchDark: '#100d1c',
    swatchLight: '#f5f4f9',
    darkColors: [
      '#f5f3ff',
      '#d4ccf2',
      '#a498cc',
      '#71659c',
      '#2e2647',
      '#211b36',
      '#171228',
      '#100d1c',
      '#130f22',
      '#07050d',
    ],
    lightBody: '#f5f4f9',
    lightShell: '#ffffff',
    lightSurface: '#ffffff',
    lightBorder: '#e2dff0',
    lightSubtle: '#efedf7',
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
    primaryShade: { light: 6, dark: 5 },
    defaultRadius: 'sm',
    fontFamily: 'Inter, -apple-system, BlinkMacSystemFont, Segoe UI, Roboto, sans-serif',
    fontFamilyMonospace: 'JetBrains Mono, ui-monospace, SFMono-Regular, Menlo, monospace',
    headings: {
      fontWeight: '600',
    },
    colors: {
      dark: preset.darkColors,
      gray: SLATE_GRAY,
      blue: PRECISION_BLUE,
      teal: MUTED_TEAL,
      yellow: MUTED_AMBER,
      red: MUTED_CRIMSON,
    },
    components: {
      Card: Card.extend({
        defaultProps: {
          radius: 'sm',
          shadow: 'none',
        },
        styles: {
          root: {
            backgroundColor: 'var(--aegis-surface)',
          },
        },
      }),
      Paper: Paper.extend({
        defaultProps: {
          radius: 'sm',
        },
      }),
      Badge: Badge.extend({
        defaultProps: {
          radius: 'sm',
        },
        styles: {
          root: {
            fontWeight: 500,
            textTransform: 'none',
            letterSpacing: '0.01em',
          },
        },
      }),
      Button: Button.extend({
        defaultProps: {
          radius: 'sm',
        },
        styles: {
          root: {
            fontWeight: 500,
          },
        },
      }),
      SegmentedControl: SegmentedControl.extend({
        defaultProps: {
          radius: 'sm',
        },
      }),
      Slider: Slider.extend({
        defaultProps: {
          size: 'xs',
          thumbSize: 14,
        },
      }),
      TextInput: TextInput.extend({ defaultProps: { radius: 'sm' } }),
      NumberInput: NumberInput.extend({ defaultProps: { radius: 'sm' } }),
      Select: Select.extend({ defaultProps: { radius: 'sm' } }),
      MultiSelect: MultiSelect.extend({ defaultProps: { radius: 'sm' } }),
      TagsInput: TagsInput.extend({ defaultProps: { radius: 'sm' } }),
      Alert: Alert.extend({
        defaultProps: {
          radius: 'sm',
        },
      }),
      Table: Table.extend({
        defaultProps: {
          verticalSpacing: 'xs',
          horizontalSpacing: 'sm',
        },
      }),
      Tabs: Tabs.extend({
        defaultProps: {
          variant: 'default',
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
