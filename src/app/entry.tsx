import { useLocalSearchParams, useRouter } from 'expo-router';
import React, { useEffect, useMemo, useState } from 'react';
import { AppState, ScrollView, StyleSheet, Text, View } from 'react-native';
import { useApp } from '../state/AppContext';
import { findOtpauthUri, parseOtpauth, totp, type OtpauthParams, type TotpResult } from '../lib/totp';
import {
  Badge,
  Button,
  Card,
  clearCopiedSecret,
  CLIPBOARD_CLEAR_MS,
  CopyButton,
  Header,
  Mono,
  Note,
  Screen,
  SCROLL_SCREEN_EDGES,
  useSafeInsets,
} from '../ui/kit';
import { radii, space, touchTarget, useAppTheme } from '../ui/theme';

export default function EntryScreen() {
  const params = useLocalSearchParams<{ path?: string }>();
  const router = useRouter();
  const app = useApp();
  const theme = useAppTheme();
  const insets = useSafeInsets();
  const fullPath = typeof params.path === 'string' ? params.path : '';

  const entry = useMemo(() => app.vault?.entries.find((e) => e.path === fullPath), [app.vault, fullPath]);
  const [revealed, setRevealed] = useState(false);
  const [now, setNow] = useState(() => Date.now());

  useEffect(() => {
    if (app.locked) {
      setRevealed(false);
      void clearCopiedSecret();
    }
  }, [app.locked]);

  useEffect(() => {
    const sub = AppState.addEventListener('change', (state) => {
      if (state !== 'active') setRevealed(false);
    });
    return () => sub.remove();
  }, []);

  const otpState = useMemo((): { params: OtpauthParams | null; error: string | null } => {
    if (!entry) return { params: null, error: null };
    const uri = findOtpauthUri(entry.value);
    if (!uri) return { params: null, error: null };
    try {
      const parsed = parseOtpauth(uri);
      if (!parsed) return { params: null, error: 'Unsupported or invalid otpauth:// URI in this entry.' };
      return { params: parsed, error: null };
    } catch (e) {
      return { params: null, error: `Invalid OTP configuration: ${e instanceof Error ? e.message : String(e)}` };
    }
  }, [entry]);
  const otp = otpState.params;

  const totpState = useMemo((): { result: TotpResult | null; error: string | null } => {
    if (!otp) return { result: null, error: otpState.error };
    try {
      return { result: totp(otp, now), error: null };
    } catch (e) {
      return { result: null, error: `Unable to generate TOTP code: ${e instanceof Error ? e.message : String(e)}` };
    }
  }, [otp, otpState.error, now]);
  const totpRes = totpState.result;
  const otpError = totpState.error;

  useEffect(() => {
    if (!otp || otpError) return;
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, [otp, otpError]);

  const autoClear = app.settings.autoClearClipboard ? CLIPBOARD_CLEAR_MS : undefined;

  if (!entry) {
    return (
      <Screen>
        <Header title="Not found" onBack={() => router.back()} />
        <View style={styles.notFoundWrap}>
          <Card>
            <Note>This entry isn't in the current vault snapshot. Sync first, then try again.</Note>
            <Button title="Sync now" onPress={() => void app.refresh()} small style={styles.topGapMd} />
          </Card>
        </View>
      </Screen>
    );
  }

  const masked = '•'.repeat(Math.min(Math.max(entry.value.replace(/\n/g, '').length, 4), 20));
  const isMultiline = entry.value.includes('\n');
  const firstLine = entry.value.split(/\r?\n/)[0] ?? '';
  const firstLineTrimmed = firstLine.trim();
  const hasPasswordLine =
    firstLineTrimmed.length > 0 && !firstLineTrimmed.toLowerCase().startsWith('otpauth://');
  const scrollBottomPadding = Math.max(space.xxl, insets.bottom + space.lg);

  return (
    <Screen edges={SCROLL_SCREEN_EDGES}>
      <Header title={entry.path} subtitle={isMultiline ? 'multiline entry' : undefined} onBack={() => router.back()} />
      <ScrollView contentContainerStyle={[styles.scrollContent, { paddingBottom: scrollBottomPadding }]}>
        {otpError ? (
          <Card style={{ borderColor: theme.colors.danger }}>
            <Text
              style={[theme.type.label, { color: theme.colors.danger, marginBottom: space.xs }]}
              allowFontScaling
              maxFontSizeMultiplier={theme.fontScale.content}
            >
              One-time code
            </Text>
            <Note tone="danger">{otpError}</Note>
          </Card>
        ) : totpRes && otp ? (
          <Card style={styles.otpCard}>
            <Text
              style={theme.type.label}
              allowFontScaling
              maxFontSizeMultiplier={theme.fontScale.content}
            >
              One-time code {otp.issuer ? `· ${otp.issuer}` : ''}
            </Text>
            <Text
              style={[theme.type.otp, styles.otpCode]}
              accessibilityLabel={`One-time code ${totpRes.code.split('').join(' ')}`}
              allowFontScaling
              maxFontSizeMultiplier={theme.fontScale.fixed}
              numberOfLines={1}
              adjustsFontSizeToFit
            >
              {totpRes.code.slice(0, Math.ceil(totpRes.digits / 2)) + ' ' + totpRes.code.slice(Math.ceil(totpRes.digits / 2))}
            </Text>
            <View
              style={[styles.progressTrack, { backgroundColor: theme.colors.bgElevated }]}
              accessibilityRole="progressbar"
              accessibilityValue={{ min: 0, max: totpRes.period, now: totpRes.secondsRemaining }}
            >
              <View
                style={[
                  styles.progressFill,
                  {
                    backgroundColor: theme.colors.accent,
                    width: `${(totpRes.secondsRemaining / totpRes.period) * 100}%`,
                  },
                ]}
              />
            </View>
            <Text
              style={[theme.type.subtitle, styles.otpExpiry]}
              allowFontScaling
              maxFontSizeMultiplier={theme.fontScale.content}
            >
              expires in {totpRes.secondsRemaining}s
            </Text>
            <CopyButton value={totpRes.code} label="Copy code" autoClearMs={autoClear} small style={styles.topGapMd} />
          </Card>
        ) : null}

        <Card>
          <View style={styles.passwordHeader}>
            <Text
              style={theme.type.label}
              allowFontScaling
              maxFontSizeMultiplier={theme.fontScale.content}
            >
              Password
            </Text>
            {isMultiline ? <Badge text="multiline" tone="accent" /> : null}
          </View>
          <View
            style={[
              styles.valueBox,
              { backgroundColor: theme.colors.bgElevated, borderColor: theme.colors.border },
            ]}
          >
            {revealed ? (
              <Mono>{entry.value}</Mono>
            ) : (
              <Text
                style={[theme.type.mono, styles.masked]}
                accessibilityLabel="Hidden password"
                allowFontScaling
                maxFontSizeMultiplier={theme.fontScale.fixed}
                numberOfLines={1}
              >
                {masked}
              </Text>
            )}
          </View>
          <View style={styles.actionRow}>
            <Button
              title={revealed ? 'Hide' : 'Reveal'}
              kind="secondary"
              small
              onPress={() => setRevealed((r) => !r)}
              accessibilityLabel={revealed ? 'Hide password' : 'Reveal password'}
            />
            {isMultiline ? (
              <>
                {hasPasswordLine ? (
                  <CopyButton value={firstLine} label="Copy password" autoClearMs={autoClear} small />
                ) : null}
                <CopyButton value={entry.value} label="Copy all" kind="secondary" autoClearMs={autoClear} small />
              </>
            ) : (
              <CopyButton value={entry.value} label="Copy" autoClearMs={autoClear} small />
            )}
          </View>
          {app.settings.autoClearClipboard ? (
            <Text
              style={[theme.type.captionSmall, styles.topGapSm]}
              allowFontScaling
              maxFontSizeMultiplier={theme.fontScale.content}
            >
              Clipboard is cleared automatically 45s after copying.
            </Text>
          ) : null}
        </Card>

        <Card>
          <Text
            style={theme.type.label}
            allowFontScaling
            maxFontSizeMultiplier={theme.fontScale.content}
          >
            Entry
          </Text>
          <View style={styles.entryMeta}>
            <Mono numberOfLines={2}>{entry.path}</Mono>
            <CopyButton value={entry.path} label="Copy path" kind="ghost" small />
          </View>
        </Card>
      </ScrollView>
    </Screen>
  );
}

const styles = StyleSheet.create({
  notFoundWrap: { padding: space.lg },
  scrollContent: {
    paddingHorizontal: space.lg,
    paddingTop: 0,
  },
  otpCard: { alignItems: 'center' },
  otpCode: { marginVertical: space.sm, width: '100%', textAlign: 'center' },
  otpExpiry: {
    marginTop: space.sm,
    fontVariant: ['tabular-nums'],
  },
  progressTrack: {
    height: space.xs,
    width: '100%',
    borderRadius: radii.pill,
    overflow: 'hidden',
    marginTop: space.xs,
  },
  progressFill: { height: space.xs },
  passwordHeader: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    marginBottom: space.md,
  },
  valueBox: {
    borderRadius: radii.sm,
    borderWidth: 1,
    padding: space.md,
    minHeight: touchTarget.min + space.xs,
    justifyContent: 'center',
  },
  masked: { letterSpacing: 1 },
  actionRow: {
    flexDirection: 'row',
    gap: space.sm,
    marginTop: space.md,
    flexWrap: 'wrap',
    alignItems: 'center',
  },
  entryMeta: {
    marginTop: space.sm,
    gap: space.sm,
    alignItems: 'flex-start',
  },
  topGapSm: { marginTop: space.sm },
  topGapMd: { marginTop: space.md },
});
