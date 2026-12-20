import { Platform, useColorScheme, type ColorSchemeName, type TextStyle } from 'react-native';

export interface ThemeColors {
  bg: string;
  bgElevated: string;
  card: string;
  border: string;
  borderStrong: string;
  text: string;
  dim: string;
  faint: string;
  accent: string;
  accentSoft: string;
  onAccent: string;
  danger: string;
  dangerSoft: string;
  ok: string;
  okSoft: string;
  warn: string;
  warnSoft: string;
  surfacePressed: string;
  accentPressed: string;
  dangerPressed: string;
  ripple: string;
  rippleOnAccent: string;
}

export const darkColors: ThemeColors = {
  bg: '#0b0e14',
  bgElevated: '#111725',
  card: '#151b26',
  border: '#232c3c',
  borderStrong: '#313d52',
  text: '#e7edf5',
  dim: '#8b98ab',
  faint: '#7a879c',
  accent: '#7aa2f7',
  accentSoft: '#1d2a44',
  onAccent: '#0b0e14',
  danger: '#f7768e',
  dangerSoft: '#3a1f2a',
  ok: '#9ece6a',
  okSoft: '#1d2f1d',
  warn: '#e0af68',
  warnSoft: '#33291a',
  surfacePressed: '#1b2334',
  accentPressed: '#658ee6',
  dangerPressed: '#4a2535',
  ripple: 'rgba(231, 237, 245, 0.14)',
  rippleOnAccent: 'rgba(11, 14, 20, 0.18)',
};

export const lightColors: ThemeColors = {
  bg: '#f5f7fb',
  bgElevated: '#eaeff7',
  card: '#ffffff',
  border: '#d5deec',
  borderStrong: '#9fb0c8',
  text: '#111827',
  dim: '#4b586e',
  faint: '#64748b',
  accent: '#2563eb',
  accentSoft: '#dbeafe',
  onAccent: '#ffffff',
  danger: '#c81e3a',
  dangerSoft: '#fde8ec',
  ok: '#166534',
  okSoft: '#dcfce7',
  warn: '#9a5b00',
  warnSoft: '#fef3c7',
  surfacePressed: '#dfe7f3',
  accentPressed: '#1d4ed8',
  dangerPressed: '#f9cfd8',
  ripple: 'rgba(17, 24, 39, 0.10)',
  rippleOnAccent: 'rgba(255, 255, 255, 0.22)',
};

/** Default dark palette export retained for backwards compatibility with non-hook callers. */
export const colors: ThemeColors = darkColors;

export const space = {
  xs: 4,
  sm: 8,
  md: 12,
  lg: 16,
  xl: 24,
  xxl: 32,
} as const;

export const radii = {
  sm: 8,
  md: 12,
  lg: 16,
  pill: 999,
} as const;

/** Minimum accessible touch target dimension (48dp per Material / WCAG guidance). */
export const touchTarget = {
  min: 48,
} as const;

/**
 * Sensible `maxFontSizeMultiplier` caps so system font scaling works everywhere
 * while fixed-format or compact chrome (TOTP digits, badges, headers) never clip.
 */
export const fontScale = {
  fixed: 1.35,
  control: 1.5,
  content: 2.0,
} as const;

export const mono = Platform.select({ android: 'monospace', ios: 'Menlo', default: 'monospace' });

export interface ThemeTypography {
  title: TextStyle;
  sectionTitle: TextStyle;
  subtitle: TextStyle;
  body: TextStyle;
  caption: TextStyle;
  captionSmall: TextStyle;
  label: TextStyle;
  badge: TextStyle;
  button: TextStyle;
  buttonSmall: TextStyle;
  navAction: TextStyle;
  mono: TextStyle;
  monoSmall: TextStyle;
  otp: TextStyle;
  heroIcon: TextStyle;
  chevron: TextStyle;
}

export function createTypography(palette: ThemeColors): ThemeTypography {
  return {
    title: { fontSize: 22, lineHeight: 28, fontWeight: '700', color: palette.text },
    sectionTitle: { fontSize: 16, lineHeight: 22, fontWeight: '600', color: palette.text },
    subtitle: { fontSize: 13, lineHeight: 18, color: palette.dim },
    body: { fontSize: 15, lineHeight: 22, color: palette.text },
    caption: { fontSize: 13, lineHeight: 19, color: palette.dim },
    captionSmall: { fontSize: 12, lineHeight: 17, color: palette.dim },
    label: {
      fontSize: 12,
      lineHeight: 16,
      fontWeight: '600',
      color: palette.dim,
      textTransform: 'uppercase',
      letterSpacing: 0.8,
    },
    badge: { fontSize: 11, lineHeight: 15, fontWeight: '600' },
    button: { fontSize: 15, lineHeight: 20, fontWeight: '600' },
    buttonSmall: { fontSize: 14, lineHeight: 18, fontWeight: '600' },
    navAction: { fontSize: 16, lineHeight: 22, fontWeight: '500', color: palette.accent },
    mono: { fontFamily: mono, fontSize: 14, lineHeight: 20, color: palette.text },
    monoSmall: { fontFamily: mono, fontSize: 13, lineHeight: 19, color: palette.text },
    otp: {
      fontFamily: mono,
      fontSize: 34,
      lineHeight: 42,
      fontWeight: '700',
      color: palette.text,
      letterSpacing: 2,
      fontVariant: ['tabular-nums'],
    },
    heroIcon: { fontSize: 42, lineHeight: 50 },
    chevron: { fontSize: 20, lineHeight: 24, color: palette.faint },
  };
}

/** Default dark typography export retained for backwards compatibility. */
export const type: ThemeTypography = createTypography(darkColors);

export interface AppTheme {
  scheme: 'dark' | 'light';
  isDark: boolean;
  statusBarStyle: 'light' | 'dark';
  colors: ThemeColors;
  type: ThemeTypography;
  space: typeof space;
  radii: typeof radii;
  touchTarget: typeof touchTarget;
  fontScale: typeof fontScale;
}

export const darkTheme: AppTheme = {
  scheme: 'dark',
  isDark: true,
  statusBarStyle: 'light',
  colors: darkColors,
  type,
  space,
  radii,
  touchTarget,
  fontScale,
};

export const lightTheme: AppTheme = {
  scheme: 'light',
  isDark: false,
  statusBarStyle: 'dark',
  colors: lightColors,
  type: createTypography(lightColors),
  space,
  radii,
  touchTarget,
  fontScale,
};

export function getTheme(scheme: ColorSchemeName | null | undefined): AppTheme {
  return scheme === 'light' ? lightTheme : darkTheme;
}

export function useAppTheme(): AppTheme {
  return getTheme(useColorScheme());
}

export const screenPadding = { padding: space.lg };
