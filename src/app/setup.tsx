import { Redirect, useRouter } from 'expo-router';
import React, { useState } from 'react';
import { KeyboardAvoidingView, Platform, ScrollView, StyleSheet, Text, View } from 'react-native';
import { useApp } from '../state/AppContext';
import { Button, Card, CopyButton, Field, Header, Mono, Note, Screen, SCROLL_SCREEN_EDGES, useSafeInsets } from '../ui/kit';
import { radii, space, useAppTheme } from '../ui/theme';

export default function SetupScreen() {
  const app = useApp();
  const router = useRouter();
  const theme = useAppTheme();
  const insets = useSafeInsets();
  const [generatedRecipient, setGeneratedRecipient] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [importValue, setImportValue] = useState('');
  const [showImport, setShowImport] = useState(false);
  const onBack = router.canGoBack() ? () => router.back() : undefined;

  if (!app.ready) {
    return (
      <Screen>
        <Header title="Set up" onBack={onBack} />
        <View style={styles.loadingWrap}>
          <Text
            style={theme.type.subtitle}
            allowFontScaling
            maxFontSizeMultiplier={theme.fontScale.content}
          >
            Loading…
          </Text>
        </View>
      </Screen>
    );
  }
  if (app.identity && !generatedRecipient) return <Redirect href="/" />;

  const doGenerate = async () => {
    setBusy(true);
    setError(null);
    try {
      const kp = await app.generateKey();
      setGeneratedRecipient(kp.recipient);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const doImport = async () => {
    setBusy(true);
    setError(null);
    try {
      await app.importKey(importValue);
      router.replace('/');
    } catch (e) {
      setError(`Not a valid age identity: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusy(false);
    }
  };

  const recipient = generatedRecipient ?? app.recipient;
  const scrollBottomPadding = Math.max(space.xxl, insets.bottom + space.lg);

  return (
    <Screen edges={SCROLL_SCREEN_EDGES}>
      <Header title="Set up this device" subtitle="age key → sops recipient" onBack={onBack} />
      <KeyboardAvoidingView style={styles.flex} behavior={Platform.OS === 'ios' ? 'padding' : 'height'}>
        <ScrollView
          contentContainerStyle={[styles.scrollContent, { paddingBottom: scrollBottomPadding }]}
          keyboardShouldPersistTaps="handled"
        >
          <Card>
            <Text
              style={[theme.type.sectionTitle, styles.sectionHeading]}
              allowFontScaling
              maxFontSizeMultiplier={theme.fontScale.content}
            >
              On-device key
            </Text>
            <Note>
              sops-pass will generate a post-quantum hybrid age key pair (ML-KEM-768 + X25519) right here on the phone.
              The private half never leaves the device; the public half (below) is added to your nixos repo's{' '}
              <Text style={[styles.bold, { color: theme.colors.text }]}>.sops.yaml</Text> so the password store gets encrypted to this device as well.
            </Note>
            {!recipient ? (
              <Button
                title="Generate key on this device"
                onPress={() => void doGenerate()}
                loading={busy}
                style={styles.topGapLg}
              />
            ) : null}
          </Card>

          {recipient ? (
            <Card>
              <Text
                style={[theme.type.label, styles.sectionHeading]}
                allowFontScaling
                maxFontSizeMultiplier={theme.fontScale.content}
              >
                This device's public key
              </Text>
              <View
                style={[
                  styles.monoBox,
                  { backgroundColor: theme.colors.bgElevated, borderColor: theme.colors.border },
                ]}
              >
                <Mono numberOfLines={3}>{recipient}</Mono>
              </View>
              <View style={styles.actionRow}>
                <CopyButton value={recipient} label="Copy key" />
              </View>
              <View style={[styles.steps, { borderTopColor: theme.colors.border }]}>
                <Text
                  style={[theme.type.sectionTitle, styles.sectionHeading]}
                  allowFontScaling
                  maxFontSizeMultiplier={theme.fontScale.content}
                >
                  Then, on the desktop:
                </Text>
                <Step n={1}>
                  Run <Code>~/Documents/git/sops-pass-mobile/scripts/add-mobile-key.sh {'<key>'}</Code> — it adds this key
                  to <Code>/persistent/etc/nixos/.sops.yaml</Code>.
                </Step>
                <Step n={2}>
                  <Code>cd /persistent/etc/nixos && sops updatekeys secrets/passwords.enc.yaml</Code> (touch your YubiKey
                  if asked).
                </Step>
                <Step n={3}>
                  <Code>git add -A && git commit -m "sops: add mobile key" && git push</Code>
                </Step>
                <Step n={4}>
                  Back here: Settings → paste a GitHub token →{' '}
                  <Text style={[styles.bold, { color: theme.colors.text }]}>Sync</Text>.
                </Step>
              </View>
              <Button title="Continue" onPress={() => router.replace('/')} style={styles.topGapMd} />
            </Card>
          ) : null}

          {!recipient ? (
            <Card>
              {!showImport ? (
                <Button title="I already have a key (restore)" kind="ghost" onPress={() => setShowImport(true)} />
              ) : (
                <>
                  <Text
                    style={[theme.type.sectionTitle, styles.sectionHeading]}
                    allowFontScaling
                    maxFontSizeMultiplier={theme.fontScale.content}
                  >
                    Import an age identity
                  </Text>
                  <Field
                    placeholder="AGE-SECRET-KEY-PQ-1… or AGE-SECRET-KEY-1…"
                    value={importValue}
                    onChangeText={setImportValue}
                    multiline
                    numberOfLines={2}
                    style={styles.fieldCompact}
                  />
                  <View style={styles.importActions}>
                    <Button title="Import" onPress={() => void doImport()} loading={busy} disabled={!importValue.trim()} />
                    <Button title="Cancel" kind="ghost" onPress={() => setShowImport(false)} />
                  </View>
                </>
              )}
            </Card>
          ) : null}

          {error ? (
            <Card style={{ borderColor: theme.colors.danger }}>
              <Note tone="danger">{error}</Note>
            </Card>
          ) : null}
        </ScrollView>
      </KeyboardAvoidingView>
    </Screen>
  );
}

function Step({ n, children }: { n: number; children: React.ReactNode }) {
  const theme = useAppTheme();
  return (
    <View style={styles.stepRow}>
      <Text
        style={[theme.type.caption, styles.stepNum, { color: theme.colors.accent }]}
        allowFontScaling
        maxFontSizeMultiplier={theme.fontScale.content}
      >
        {n}.
      </Text>
      <Text
        style={[theme.type.caption, styles.flex]}
        allowFontScaling
        maxFontSizeMultiplier={theme.fontScale.content}
      >
        {children}
      </Text>
    </View>
  );
}

function Code({ children }: { children: React.ReactNode }) {
  const theme = useAppTheme();
  return (
    <Text
      style={theme.type.monoSmall}
      allowFontScaling
      maxFontSizeMultiplier={theme.fontScale.content}
    >
      {children}
    </Text>
  );
}

const styles = StyleSheet.create({
  flex: { flex: 1 },
  loadingWrap: { padding: space.lg },
  scrollContent: {
    paddingHorizontal: space.lg,
    paddingTop: 0,
  },
  sectionHeading: { marginBottom: space.sm },
  bold: { fontWeight: '700' },
  monoBox: {
    borderRadius: radii.sm,
    borderWidth: 1,
    padding: space.md,
  },
  actionRow: { flexDirection: 'row', gap: space.sm, marginTop: space.md, flexWrap: 'wrap' },
  importActions: { flexDirection: 'row', gap: space.sm, flexWrap: 'wrap' },
  fieldCompact: { marginBottom: space.sm },
  steps: {
    marginTop: space.lg,
    borderTopWidth: 1,
    paddingTop: space.md,
  },
  stepRow: { flexDirection: 'row', marginBottom: space.sm },
  stepNum: { fontWeight: '700', width: space.xl },
  topGapMd: { marginTop: space.md },
  topGapLg: { marginTop: space.lg },
});
