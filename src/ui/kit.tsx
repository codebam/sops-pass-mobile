import React, { useCallback, useContext, useEffect, useRef, useState } from 'react';
import {
  ActivityIndicator,
  Platform,
  Pressable,
  StyleSheet,
  Text,
  TextInput,
  View,
  type StyleProp,
  type TextInputProps,
  type TextStyle,
  type ViewStyle,
} from 'react-native';
import { SafeAreaInsetsContext, SafeAreaView, type Edge, type EdgeInsets } from 'react-native-safe-area-context';
import * as Clipboard from 'expo-clipboard';
import { radii, space, touchTarget, useAppTheme } from './theme';

export const CLIPBOARD_CLEAR_MS = 45_000;

let clipboardClearTimer: ReturnType<typeof setTimeout> | null = null;
let lastCopiedValue: string | null = null;
let clipboardGeneration = 0;

function cancelClipboardTimer(): void {
  if (clipboardClearTimer !== null) {
    clearTimeout(clipboardClearTimer);
    clipboardClearTimer = null;
  }
}

/** Clear the clipboard immediately if it still holds the last secret copied via `copyText`. */
export async function clearCopiedSecret(): Promise<void> {
  cancelClipboardTimer();
  const expected = lastCopiedValue;
  const gen = ++clipboardGeneration;
  lastCopiedValue = null;
  if (expected === null) return;
  try {
    const current = await Clipboard.getStringAsync();
    if (gen === clipboardGeneration && current === expected) {
      await Clipboard.setStringAsync('');
    }
  } catch {
    /* ignore clipboard read/write failures */
  }
}

/** Copy to clipboard; optionally wipe the clipboard again after `autoClearMs` if unchanged. */
export async function copyText(text: string, autoClearMs?: number): Promise<void> {
  cancelClipboardTimer();
  const gen = ++clipboardGeneration;
  lastCopiedValue = null;
  await Clipboard.setStringAsync(text);
  if (gen !== clipboardGeneration) return;
  if (autoClearMs && autoClearMs > 0) {
    lastCopiedValue = text;
    clipboardClearTimer = setTimeout(() => {
      clipboardClearTimer = null;
      const expected = lastCopiedValue;
      const timerGen = clipboardGeneration;
      lastCopiedValue = null;
      if (expected === null) return;
      Clipboard.getStringAsync()
        .then((current) => {
          if (timerGen === clipboardGeneration && current === expected) {
            return Clipboard.setStringAsync('');
          }
        })
        .catch(() => {});
    }, autoClearMs);
  }
}

const ZERO_INSETS: EdgeInsets = { top: 0, right: 0, bottom: 0, left: 0 };
const ALL_EDGES: readonly Edge[] = ['top', 'right', 'bottom', 'left'];
export const SCROLL_SCREEN_EDGES: readonly Edge[] =
  Platform.OS === 'web' ? ALL_EDGES : ['top', 'right', 'left'];

/**
 * Returns active safe-area insets on native, or zero insets on web where
 * `SafeAreaProvider` is intentionally omitted in favor of CSS `env()` insets.
 */
export function useSafeInsets(): EdgeInsets {
  const insets = useContext(SafeAreaInsetsContext);
  return insets ?? ZERO_INSETS;
}

function getWebSafeAreaStyle(edges: readonly Edge[]): ViewStyle {
  const edgeSet = new Set(edges);
  const s: Record<string, string> = {};
  if (edgeSet.has('top')) s.paddingTop = 'env(safe-area-inset-top, 0px)';
  if (edgeSet.has('right')) s.paddingRight = 'env(safe-area-inset-right, 0px)';
  if (edgeSet.has('bottom')) s.paddingBottom = 'env(safe-area-inset-bottom, 0px)';
  if (edgeSet.has('left')) s.paddingLeft = 'env(safe-area-inset-left, 0px)';
  return s as unknown as ViewStyle;
}

export function Screen({
  children,
  style,
  edges = ALL_EDGES,
}: {
  children: React.ReactNode;
  style?: StyleProp<ViewStyle>;
  edges?: readonly Edge[];
}) {
  const theme = useAppTheme();
  const bgStyle = { backgroundColor: theme.colors.bg };
  if (Platform.OS === 'web') {
    return <View style={[styles.screen, bgStyle, getWebSafeAreaStyle(edges), style]}>{children}</View>;
  }
  return (
    <SafeAreaView style={[styles.screen, bgStyle, style]} edges={edges}>
      {children}
    </SafeAreaView>
  );
}

export function Header({
  title,
  subtitle,
  onBack,
  right,
}: {
  title: string;
  subtitle?: string;
  onBack?: () => void;
  right?: React.ReactNode;
}) {
  const theme = useAppTheme();
  return (
    <View style={styles.header}>
      <View style={styles.headerLeading}>
        {onBack ? (
          <Pressable
            onPress={onBack}
            android_ripple={{ color: theme.colors.ripple, borderless: false }}
            style={({ pressed }) => [
              styles.backBtn,
              pressed && {
                backgroundColor: theme.colors.surfacePressed,
                opacity: Platform.OS === 'android' ? 1 : 0.85,
              },
            ]}
            accessibilityRole="button"
            accessibilityLabel="Back"
          >
            <Text
              style={theme.type.navAction}
              allowFontScaling
              maxFontSizeMultiplier={theme.fontScale.fixed}
            >
              ‹ Back
            </Text>
          </Pressable>
        ) : null}
        <View style={styles.headerTitleWrap}>
          <Text
            style={theme.type.title}
            numberOfLines={1}
            accessibilityRole="header"
            allowFontScaling
            maxFontSizeMultiplier={theme.fontScale.fixed}
          >
            {title}
          </Text>
          {subtitle ? (
            <Text
              style={theme.type.subtitle}
              numberOfLines={1}
              allowFontScaling
              maxFontSizeMultiplier={theme.fontScale.control}
            >
              {subtitle}
            </Text>
          ) : null}
        </View>
      </View>
      {right ? <View style={styles.headerRight}>{right}</View> : null}
    </View>
  );
}

export function Card({ children, style }: { children: React.ReactNode; style?: StyleProp<ViewStyle> }) {
  const theme = useAppTheme();
  return (
    <View
      style={[
        styles.card,
        { backgroundColor: theme.colors.card, borderColor: theme.colors.border },
        style,
      ]}
    >
      {children}
    </View>
  );
}

export function Button({
  title,
  onPress,
  kind = 'primary',
  disabled,
  loading,
  small,
  style,
  accessibilityLabel,
  accessibilityHint,
}: {
  title: string;
  onPress: () => void;
  kind?: 'primary' | 'secondary' | 'danger' | 'ghost';
  disabled?: boolean;
  loading?: boolean;
  small?: boolean;
  style?: StyleProp<ViewStyle>;
  accessibilityLabel?: string;
  accessibilityHint?: string;
}) {
  const theme = useAppTheme();
  const { colors } = theme;
  const isDisabled = !!(disabled || loading);

  const palette =
    kind === 'primary'
      ? {
          bg: colors.accent,
          pressedBg: colors.accentPressed,
          fg: colors.onAccent,
          ripple: colors.rippleOnAccent,
          borderColor: undefined,
        }
      : kind === 'danger'
        ? {
            bg: colors.dangerSoft,
            pressedBg: colors.dangerPressed,
            fg: colors.danger,
            ripple: colors.ripple,
            borderColor: undefined,
          }
        : kind === 'secondary'
          ? {
              bg: colors.bgElevated,
              pressedBg: colors.surfacePressed,
              fg: colors.text,
              ripple: colors.ripple,
              borderColor: colors.border,
            }
          : {
              bg: 'transparent',
              pressedBg: colors.surfacePressed,
              fg: colors.accent,
              ripple: colors.ripple,
              borderColor: colors.borderStrong,
            };

  return (
    <Pressable
      onPress={onPress}
      disabled={isDisabled}
      android_ripple={{ color: palette.ripple, borderless: false }}
      accessibilityRole="button"
      accessibilityLabel={accessibilityLabel ?? title}
      accessibilityHint={accessibilityHint}
      accessibilityState={{ disabled: isDisabled, busy: !!loading }}
      style={({ pressed }) => [
        styles.button,
        small && styles.buttonSmall,
        {
          backgroundColor: pressed && !isDisabled ? palette.pressedBg : palette.bg,
          opacity: disabled ? 0.45 : pressed && !isDisabled && Platform.OS !== 'android' ? 0.88 : 1,
        },
        palette.borderColor ? { borderWidth: 1, borderColor: palette.borderColor } : null,
        style,
      ]}
    >
      {loading ? (
        <ActivityIndicator size="small" color={palette.fg} />
      ) : (
        <Text
          style={[
            small ? theme.type.buttonSmall : theme.type.button,
            styles.buttonText,
            { color: palette.fg },
          ]}
          allowFontScaling
          maxFontSizeMultiplier={theme.fontScale.control}
        >
          {title}
        </Text>
      )}
    </Pressable>
  );
}

export function CopyButton({
  value,
  label = 'Copy',
  autoClearMs,
  small,
  style,
  kind = 'primary',
  accessibilityLabel,
}: {
  value: string;
  label?: string;
  autoClearMs?: number;
  small?: boolean;
  style?: StyleProp<ViewStyle>;
  kind?: 'primary' | 'secondary' | 'ghost' | 'danger';
  accessibilityLabel?: string;
}) {
  const [copied, setCopied] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const onPress = useCallback(() => {
    copyText(value, autoClearMs).catch(() => {});
    setCopied(true);
    if (timer.current) clearTimeout(timer.current);
    timer.current = setTimeout(() => setCopied(false), 1400);
  }, [value, autoClearMs]);
  useEffect(() => () => {
    if (timer.current) clearTimeout(timer.current);
  }, []);
  return (
    <Button
      title={copied ? 'Copied ✓' : label}
      accessibilityLabel={accessibilityLabel ?? (copied ? 'Copied' : label)}
      onPress={onPress}
      kind={copied ? 'secondary' : kind}
      small={small}
      style={style}
    />
  );
}

export function ListRow({
  title,
  subtitle,
  onPress,
  disabled,
  right,
  accessibilityLabel,
  accessibilityHint,
  style,
}: {
  title: string;
  subtitle?: string;
  onPress: () => void;
  disabled?: boolean;
  right?: React.ReactNode;
  accessibilityLabel?: string;
  accessibilityHint?: string;
  style?: StyleProp<ViewStyle>;
}) {
  const theme = useAppTheme();
  return (
    <Pressable
      onPress={onPress}
      disabled={disabled}
      android_ripple={{ color: theme.colors.ripple, borderless: false }}
      accessibilityRole="button"
      accessibilityLabel={accessibilityLabel ?? title}
      accessibilityHint={accessibilityHint}
      accessibilityState={{ disabled: !!disabled }}
      style={({ pressed }) => [
        styles.listRow,
        { borderBottomColor: theme.colors.border },
        pressed && !disabled && {
          backgroundColor: theme.colors.surfacePressed,
          opacity: Platform.OS === 'android' ? 1 : 0.9,
        },
        disabled && { opacity: 0.5 },
        style,
      ]}
    >
      <View style={styles.listRowBody}>
        <Text
          style={theme.type.body}
          numberOfLines={1}
          allowFontScaling
          maxFontSizeMultiplier={theme.fontScale.content}
        >
          {title}
        </Text>
        {subtitle ? (
          <Text
            style={theme.type.subtitle}
            numberOfLines={1}
            allowFontScaling
            maxFontSizeMultiplier={theme.fontScale.content}
          >
            {subtitle}
          </Text>
        ) : null}
      </View>
      {right !== undefined ? (
        right
      ) : (
        <Text
          style={[theme.type.chevron, styles.listRowChevron]}
          allowFontScaling
          maxFontSizeMultiplier={theme.fontScale.fixed}
          accessibilityElementsHidden
          importantForAccessibility="no"
        >
          ›
        </Text>
      )}
    </Pressable>
  );
}

export function Mono({
  children,
  style,
  numberOfLines,
  maxFontSizeMultiplier,
}: {
  children: React.ReactNode;
  style?: StyleProp<TextStyle>;
  numberOfLines?: number;
  maxFontSizeMultiplier?: number;
}) {
  const theme = useAppTheme();
  return (
    <Text
      style={[theme.type.mono, style]}
      numberOfLines={numberOfLines}
      selectable
      allowFontScaling
      maxFontSizeMultiplier={maxFontSizeMultiplier ?? theme.fontScale.content}
    >
      {children}
    </Text>
  );
}

export function Field({
  label,
  style,
  accessibilityLabel,
  onFocus,
  onBlur,
  multiline,
  ...props
}: TextInputProps & { label?: string; style?: StyleProp<ViewStyle> }) {
  const theme = useAppTheme();
  const [focused, setFocused] = useState(false);

  return (
    <View style={[styles.fieldWrap, style]}>
      {label ? (
        <Text
          style={[theme.type.label, styles.fieldLabel]}
          allowFontScaling
          maxFontSizeMultiplier={theme.fontScale.content}
        >
          {label}
        </Text>
      ) : null}
      <TextInput
        placeholderTextColor={theme.colors.faint}
        selectionColor={theme.colors.accent}
        style={[
          styles.input,
          theme.type.body,
          {
            backgroundColor: theme.colors.bgElevated,
            borderColor: focused ? theme.colors.accent : theme.colors.border,
          },
          multiline && styles.inputMultiline,
        ]}
        autoCapitalize="none"
        autoCorrect={false}
        multiline={multiline}
        textAlignVertical={multiline ? 'top' : 'center'}
        allowFontScaling
        maxFontSizeMultiplier={theme.fontScale.control}
        accessibilityLabel={accessibilityLabel ?? label}
        onFocus={(e) => {
          setFocused(true);
          onFocus?.(e);
        }}
        onBlur={(e) => {
          setFocused(false);
          onBlur?.(e);
        }}
        {...props}
      />
    </View>
  );
}

export function Badge({ text, tone = 'dim' }: { text: string; tone?: 'dim' | 'ok' | 'warn' | 'danger' | 'accent' }) {
  const theme = useAppTheme();
  const { colors } = theme;
  const map = {
    dim: { bg: colors.bgElevated, fg: colors.dim },
    ok: { bg: colors.okSoft, fg: colors.ok },
    warn: { bg: colors.warnSoft, fg: colors.warn },
    danger: { bg: colors.dangerSoft, fg: colors.danger },
    accent: { bg: colors.accentSoft, fg: colors.accent },
  } as const;
  const c = map[tone];
  return (
    <View style={[styles.badge, { backgroundColor: c.bg }]}>
      <Text
        style={[theme.type.badge, { color: c.fg }]}
        allowFontScaling
        maxFontSizeMultiplier={theme.fontScale.fixed}
      >
        {text}
      </Text>
    </View>
  );
}

export function Note({
  children,
  tone = 'dim',
  style,
}: {
  children: React.ReactNode;
  tone?: 'dim' | 'warn' | 'danger';
  style?: StyleProp<TextStyle>;
}) {
  const theme = useAppTheme();
  const color =
    tone === 'danger' ? theme.colors.danger : tone === 'warn' ? theme.colors.warn : theme.colors.dim;
  return (
    <Text
      style={[theme.type.caption, { color }, style]}
      allowFontScaling
      maxFontSizeMultiplier={theme.fontScale.content}
    >
      {children}
    </Text>
  );
}

const styles = StyleSheet.create({
  screen: { flex: 1 },
  header: {
    flexDirection: 'row',
    alignItems: 'center',
    paddingHorizontal: space.lg,
    paddingTop: space.sm,
    paddingBottom: space.md,
    minHeight: touchTarget.min + space.md,
  },
  headerLeading: { flexDirection: 'row', alignItems: 'center', flex: 1, minWidth: 0 },
  headerTitleWrap: { flex: 1, minWidth: 0 },
  headerRight: { marginLeft: space.sm, flexShrink: 0 },
  backBtn: {
    minHeight: touchTarget.min,
    minWidth: touchTarget.min,
    justifyContent: 'center',
    paddingHorizontal: space.xs,
    marginLeft: -space.xs,
    marginRight: space.sm,
    borderRadius: radii.sm,
    overflow: 'hidden',
  },
  card: {
    borderRadius: radii.md,
    borderWidth: 1,
    padding: space.lg,
    marginBottom: space.md,
  },
  button: {
    minHeight: touchTarget.min,
    minWidth: touchTarget.min,
    borderRadius: radii.sm,
    paddingVertical: space.md,
    paddingHorizontal: space.lg,
    alignItems: 'center',
    justifyContent: 'center',
    overflow: 'hidden',
  },
  buttonSmall: {
    minHeight: touchTarget.min,
    minWidth: touchTarget.min,
    paddingVertical: space.sm,
    paddingHorizontal: space.md,
  },
  buttonText: {
    textAlign: 'center',
  },
  listRow: {
    minHeight: touchTarget.min,
    flexDirection: 'row',
    alignItems: 'center',
    paddingVertical: space.md,
    paddingHorizontal: space.sm,
    borderBottomWidth: StyleSheet.hairlineWidth,
    borderRadius: radii.sm,
    overflow: 'hidden',
  },
  listRowBody: { flex: 1, minWidth: 0 },
  listRowChevron: { marginLeft: space.sm },
  fieldWrap: { marginBottom: space.md },
  fieldLabel: { marginBottom: space.xs },
  input: {
    minHeight: touchTarget.min,
    borderWidth: 1,
    borderRadius: radii.sm,
    paddingHorizontal: space.md,
    paddingVertical: space.md,
  },
  inputMultiline: {
    minHeight: touchTarget.min + space.xl,
  },
  badge: {
    paddingHorizontal: space.sm,
    paddingVertical: space.xs,
    borderRadius: radii.pill,
    alignSelf: 'flex-start',
  },
});
