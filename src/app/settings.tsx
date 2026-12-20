import { useFocusEffect, useRouter } from 'expo-router';
import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Alert, AppState, KeyboardAvoidingView, Platform, ScrollView, StyleSheet, Switch, Text, View } from 'react-native';
import { useApp } from '../state/AppContext';
import { isPqIdentity } from '../lib/age';
import { isAutofillServiceEnabled, openAutofillSettings } from '../lib/autofillBridge';
import { deviceKeySelfTest, type SelfTestResult } from '../lib/selftest';
import { clearCachedVault, DEFAULT_SETTINGS } from '../lib/storage';
import { Badge, Button, Card, clearCopiedSecret, CLIPBOARD_CLEAR_MS, CopyButton, Field, Header, Mono, Note, Screen } from '../ui/kit';
import { colors, space, type as typography } from '../ui/theme';

export default function SettingsScreen() {
  const app = useApp();
  const router = useRouter();

  const [owner, setOwner] = useState(app.settings.sync.owner);
  const [repo, setRepo] = useState(app.settings.sync.repo);
  const [branch, setBranch] = useState(app.settings.sync.branch);
  const [path, setPath] = useState(app.settings.sync.path);
  const [tokenInput, setTokenInput] = useState(app.token);
  const [showToken, setShowToken] = useState(false);
  const [showIdentity, setShowIdentity] = useState(false);
  const [showImport, setShowImport] = useState(false);
  const [importInput, setImportInput] = useState('');
  const [migrateBusy, setMigrateBusy] = useState(false);
  const [migrateNote, setMigrateNote] = useState<string | null>(null);
  const [selfTest, setSelfTest] = useState<SelfTestResult | null>(null);
  const [selfTestBusy, setSelfTestBusy] = useState(false);
  const [note, setNote] = useState<string | null>(null);
  const [autofillEnabled, setAutofillEnabled] = useState<boolean | null>(null);
  const [autofillError, setAutofillError] = useState<string | null>(null);
  const [checkSaveResult, setCheckSaveResult] = useState(0);
  const handledSaveResultRef = useRef(0);
  const pendingConfigChangeRef = useRef(false);

  const refreshAutofillStatus = useCallback(() => {
    if (Platform.OS !== 'android') return;
    void isAutofillServiceEnabled().then((enabled) => setAutofillEnabled(enabled));
  }, []);

  useFocusEffect(
    useCallback(() => {
      refreshAutofillStatus();
    }, [refreshAutofillStatus]),
  );

  useEffect(() => {
    if (app.locked) {
      setShowToken(false);
      setShowIdentity(false);
      void clearCopiedSecret();
    }
  }, [app.locked]);

  useEffect(() => {
    const sub = AppState.addEventListener('change', (state) => {
      if (state === 'active') {
        if (Platform.OS === 'android') refreshAutofillStatus();
      } else {
        setShowToken(false);
        setShowIdentity(false);
      }
    });
    return () => sub.remove();
  }, [refreshAutofillStatus]);

  useEffect(() => {
    if (checkSaveResult === 0 || checkSaveResult === handledSaveResultRef.current || app.syncing) return;
    handledSaveResultRef.current = checkSaveResult;
    const configChanged = pendingConfigChangeRef.current;
    pendingConfigChangeRef.current = false;
    if (app.syncError) {
      if (configChanged) {
        clearCachedVault();
        setNote('Settings saved, but sync failed. Previous cached vault cleared.');
      } else {
        setNote('Settings saved, but sync failed.');
      }
    } else {
      setNote('Saved.');
    }
  }, [checkSaveResult, app.syncing, app.syncError]);

  const handleOpenAutofillSettings = async () => {
    setAutofillError(null);
    try {
      await openAutofillSettings();
    } catch (e) {
      setAutofillError(e instanceof Error ? e.message : String(e));
    }
  };

  useEffect(() => {
    setOwner(app.settings.sync.owner);
    setRepo(app.settings.sync.repo);
    setBranch(app.settings.sync.branch);
    setPath(app.settings.sync.path);
  }, [app.settings.sync.owner, app.settings.sync.repo, app.settings.sync.branch, app.settings.sync.path]);

  useEffect(() => {
    setTokenInput(app.token);
  }, [app.token]);

  const saveSync = async () => {
    if (app.syncing) {
      setNote('Sync already in progress — wait for it to finish and try again.');
      return;
    }
    const nextSync = { owner: owner.trim(), repo: repo.trim(), branch: branch.trim(), path: path.trim() };
    const configChanged =
      nextSync.owner !== app.settings.sync.owner ||
      nextSync.repo !== app.settings.sync.repo ||
      nextSync.branch !== app.settings.sync.branch ||
      nextSync.path !== app.settings.sync.path;
    setNote('Saved — syncing…');
    await app.updateSyncConfig(nextSync);
    await app.updateToken(tokenInput.trim());
    if (!app.identity) {
      setNote('Saved. Set up a device key to sync.');
      return;
    }
    pendingConfigChangeRef.current = configChanged;
    await app.refresh();
    setCheckSaveResult((n) => n + 1);
  };

  const confirmMigratePq = () => {
    Alert.alert(
      app.isPostQuantum ? 'Rotate post-quantum key?' : 'Upgrade to post-quantum key?',
      'Generates a new hybrid ML-KEM-768 + X25519 (age1pq1…) key on this device without wiping your GitHub token or settings. Your previous key is kept as a temporary fallback so the vault stays readable until you add the new public key to .sops.yaml and sync.',
      [
        { text: 'Cancel', style: 'cancel' },
        {
          text: app.isPostQuantum ? 'Rotate key' : 'Upgrade to PQ',
          onPress: () => {
            void (async () => {
              setMigrateBusy(true);
              setMigrateNote(null);
              setSelfTest(null);
              try {
                await app.migrateToPqKey();
                setMigrateNote('Post-quantum key generated. Copy the new age1pq1… public key below, add it to .sops.yaml, run sops updatekeys, and tap Sync now.');
              } catch (e) {
                setMigrateNote(`Migration failed: ${e instanceof Error ? e.message : String(e)}`);
              } finally {
                setMigrateBusy(false);
              }
            })();
          },
        },
      ],
    );
  };

  const executeReplaceKey = async () => {
    setMigrateBusy(true);
    setMigrateNote(null);
    setSelfTest(null);
    try {
      await app.replaceKey(importInput);
      setImportInput('');
      setShowImport(false);
      setMigrateNote('Key replaced. Previous key kept as temporary fallback until next sync.');
    } catch (e) {
      setMigrateNote(`Invalid age identity: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setMigrateBusy(false);
    }
  };

  const doReplaceKey = () => {
    const trimmed = importInput.trim();
    if (app.isPostQuantum && trimmed.toUpperCase().startsWith('AGE-SECRET-KEY-1') && !isPqIdentity(trimmed)) {
      Alert.alert(
        'Downgrade to classical key?',
        'This device currently uses a post-quantum hybrid (ML-KEM-768 + X25519) key. Importing a classical X25519 (AGE-SECRET-KEY-1…) key removes post-quantum protection until you upgrade again. Your current PQ key will be kept as a temporary fallback until next sync.',
        [
          { text: 'Cancel', style: 'cancel' },
          { text: 'Downgrade key', style: 'destructive', onPress: () => void executeReplaceKey() },
        ],
      );
      return;
    }
    void executeReplaceKey();
  };

  const confirmReset = () => {
    Alert.alert(
      'Reset this app?',
      'The on-device key, GitHub token, settings and cached vault will be deleted from this device. Your passwords and the repo are not affected.',
      [
        { text: 'Cancel', style: 'cancel' },
        {
          text: 'Reset',
          style: 'destructive',
          onPress: () => {
            void Promise.all([clearCopiedSecret(), app.wipe()]).then(() => router.replace('/'));
          },
        },
      ],
    );
  };

  const runSelfTest = async () => {
    if (!app.identity) return;
    setSelfTestBusy(true);
    setSelfTest(null);
    try {
      setSelfTest(await deviceKeySelfTest(app.identity));
    } catch (e) {
      setSelfTest({ ok: false, derivedRecipient: '—', message: `FAIL — ${e instanceof Error ? e.message : String(e)}` });
    } finally {
      setSelfTestBusy(false);
    }
  };

  const autoClear = app.settings.autoClearClipboard ? CLIPBOARD_CLEAR_MS : undefined;

  return (
    <Screen>
      <Header title="Settings" onBack={() => router.back()} />
      <KeyboardAvoidingView style={{ flex: 1 }} behavior={Platform.OS === 'ios' ? 'padding' : 'height'}>
        <ScrollView contentContainerStyle={{ padding: space.lg, paddingTop: 0 }} keyboardShouldPersistTaps="handled">
        <Card>
          <Text style={{ ...typography.body, fontWeight: '600', marginBottom: space.sm }}>Sync source</Text>
          <Note>
            The encrypted store is fetched from a <Text style={styles.bold}>private GitHub repo</Text> via the contents
            API and decrypted locally. The token needs read-only access (fine-grained: Contents → Read).
          </Note>
          <View style={{ marginTop: space.md }}>
            <Field label="owner" value={owner} onChangeText={setOwner} placeholder="codebam" />
            <Field label="repo" value={repo} onChangeText={setRepo} placeholder="nixos" />
            <Field label="branch" value={branch} onChangeText={setBranch} placeholder={DEFAULT_SETTINGS.sync.branch} />
            <Field label="path" value={path} onChangeText={setPath} placeholder="secrets/passwords.enc.yaml" />
            <Field
              label="github token (fine-grained PAT, Contents: Read)"
              value={tokenInput}
              onChangeText={setTokenInput}
              placeholder="github_pat_…"
              secureTextEntry={!showToken}
            />
            <View style={{ flexDirection: 'row', gap: space.sm, flexWrap: 'wrap', marginTop: space.xs }}>
              <Button title="Save & sync" onPress={() => void saveSync()} loading={app.syncing} />
              <Button title="Sync now" kind="secondary" onPress={() => void app.refresh()} loading={app.syncing} />
              <Button title={showToken ? 'Hide token' : 'Show token'} kind="ghost" onPress={() => setShowToken((s) => !s)} />
            </View>
            {note ? <Text style={{ ...typography.subtitle, marginTop: space.sm }}>{note}</Text> : null}
            {app.syncError ? (
              <Text style={{ color: colors.danger, fontSize: 13, marginTop: space.sm, lineHeight: 19 }}>{app.syncError}</Text>
            ) : null}
          </View>
        </Card>

        <Card>
          <Text style={{ ...typography.body, fontWeight: '600', marginBottom: space.sm }}>Security</Text>
          <View style={styles.switchRow}>
            <View style={{ flex: 1, paddingRight: space.md }}>
              <Text style={typography.body}>Require unlock</Text>
              <Text style={typography.subtitle}>Biometric / device-credential prompt on open and when the app returns from the background.</Text>
            </View>
            <Switch
              value={app.settings.lockEnabled}
              onValueChange={(v) => void app.updateSettings({ lockEnabled: v })}
              trackColor={{ false: colors.border, true: colors.accentSoft }}
              thumbColor={app.settings.lockEnabled ? colors.accent : colors.faint}
              accessibilityLabel="Require unlock"
            />
          </View>
          <View style={[styles.switchRow, { borderTopWidth: 1, borderTopColor: colors.border, marginTop: space.md, paddingTop: space.md }]}>
            <View style={{ flex: 1, paddingRight: space.md }}>
              <Text style={typography.body}>Auto-clear clipboard</Text>
              <Text style={typography.subtitle}>Wipe the clipboard 45 s after copying a secret.</Text>
            </View>
            <Switch
              value={app.settings.autoClearClipboard}
              onValueChange={(v) => void app.updateSettings({ autoClearClipboard: v })}
              trackColor={{ false: colors.border, true: colors.accentSoft }}
              thumbColor={app.settings.autoClearClipboard ? colors.accent : colors.faint}
              accessibilityLabel="Auto-clear clipboard"
            />
          </View>
        </Card>

        {Platform.OS === 'android' ? (
          <Card>
            <View style={styles.keyHeaderRow}>
              <Text style={{ ...typography.body, fontWeight: '600' }}>Android Autofill</Text>
              <Badge
                text={autofillEnabled ? 'Active' : autofillEnabled === false ? 'Not enabled' : 'Checking…'}
                tone={autofillEnabled ? 'ok' : 'dim'}
              />
            </View>
            <Note>
              Autofill usernames, passwords, and TOTP codes in Android browsers and apps directly from your encrypted
              vault. Plaintext credentials are never written to disk.
            </Note>
            <View style={{ flexDirection: 'row', gap: space.sm, marginTop: space.md, flexWrap: 'wrap' }}>
              <Button
                title={autofillEnabled ? 'Autofill settings' : 'Enable Android Autofill'}
                kind={autofillEnabled ? 'secondary' : 'primary'}
                small
                onPress={() => void handleOpenAutofillSettings()}
              />
            </View>
            {autofillError ? (
              <Text style={{ color: colors.danger, fontSize: 12.5, marginTop: space.sm }}>{autofillError}</Text>
            ) : null}
          </Card>
        ) : null}

        <Card>
          <View style={styles.keyHeaderRow}>
            <Text style={{ ...typography.body, fontWeight: '600' }}>Device key</Text>
            {app.identity ? (
              <Text style={{ fontSize: 12, fontWeight: '600', color: app.isPostQuantum ? colors.accent : colors.warn }}>
                {app.isPostQuantum ? 'PQ ML-KEM-768 + X25519' : 'Classical X25519'}
              </Text>
            ) : null}
          </View>
          {app.recipient ? (
            <>
              <Text style={typography.label}>public key (age recipient)</Text>
              <View style={styles.monoBox}>
                <Mono numberOfLines={4}>{app.recipient}</Mono>
              </View>
              <View style={{ flexDirection: 'row', gap: space.sm, marginTop: space.md, flexWrap: 'wrap' }}>
                <CopyButton value={app.recipient} label="Copy public key" small />
                <Button
                  title={showIdentity ? 'Hide private key' : 'Reveal private key'}
                  kind={showIdentity ? 'secondary' : 'ghost'}
                  small
                  onPress={() => setShowIdentity((s) => !s)}
                />
              </View>
            </>
          ) : (
            <Note>No key on this device yet.</Note>
          )}

          {app.identity ? (
            <View style={{ marginTop: space.md, gap: space.sm }}>
              <View style={{ flexDirection: 'row', gap: space.sm, flexWrap: 'wrap' }}>
                <Button
                  title={app.isPostQuantum ? 'Rotate PQ key' : 'Upgrade to Post-Quantum Key'}
                  kind={app.isPostQuantum ? 'secondary' : 'primary'}
                  small
                  loading={migrateBusy}
                  onPress={confirmMigratePq}
                />
                <Button
                  title={showImport ? 'Cancel import' : 'Import / replace key'}
                  kind="ghost"
                  small
                  onPress={() => setShowImport((s) => !s)}
                />
              </View>
              {migrateNote ? (
                <Text style={{ fontSize: 12.5, lineHeight: 18, color: colors.accent }}>{migrateNote}</Text>
              ) : null}
              {showImport ? (
                <View style={{ marginTop: space.xs }}>
                  <Field
                    label="new age identity (AGE-SECRET-KEY-PQ-1… or AGE-SECRET-KEY-1…)"
                    placeholder="AGE-SECRET-KEY-PQ-1…"
                    value={importInput}
                    onChangeText={setImportInput}
                    multiline
                    numberOfLines={2}
                  />
                  <Button
                    title="Replace key (keep settings)"
                    kind="secondary"
                    small
                    loading={migrateBusy}
                    disabled={!importInput.trim()}
                    onPress={() => void doReplaceKey()}
                  />
                </View>
              ) : null}
            </View>
          ) : null}

          {app.fallbackIdentity ? (
            <View style={{ marginTop: space.md }}>
              <Note tone="warn">
                Previous key ({app.fallbackRecipient ? `${app.fallbackRecipient.slice(0, 18)}…` : 'legacy'}) is kept as
                a temporary fallback so the vault stays readable until you enroll the new key in .sops.yaml and sync. It
                clears automatically once the new key decrypts the vault.
              </Note>
              <Button
                title="Remove fallback key now"
                kind="ghost"
                small
                style={{ marginTop: space.xs, alignSelf: 'flex-start' }}
                onPress={() => void app.clearFallbackKey()}
              />
            </View>
          ) : null}

          {showIdentity && app.identity ? (
            <View style={{ marginTop: space.md }}>
              <Note tone="warn">
                Secret — anyone with this string can read every file encrypted to this device. Use it only to back the
                key up into *your* password manager.
              </Note>
              <View style={[styles.monoBox, { marginTop: space.sm, borderColor: colors.danger }]}>
                <Mono numberOfLines={4}>{app.identity}</Mono>
              </View>
              <CopyButton value={app.identity} label="Copy private key" kind="danger" autoClearMs={autoClear} small style={{ marginTop: space.sm }} />
            </View>
          ) : null}
          {app.identity ? (
            <View style={{ marginTop: space.md }}>
              <Button
                title="Run device-key self-test"
                kind="secondary"
                small
                onPress={() => void runSelfTest()}
                loading={selfTestBusy}
              />
              {selfTest ? (
                <Text
                  style={{
                    marginTop: space.sm,
                    fontSize: 12.5,
                    lineHeight: 18,
                    color: selfTest.ok ? colors.accent : colors.danger,
                  }}
                >
                  {selfTest.message}
                </Text>
              ) : (
                <Text style={{ ...typography.subtitle, marginTop: space.xs }}>
                  Verifies the full on-device key derivation and age decryption path for this device's key.
                </Text>
              )}
            </View>
          ) : null}
          <View style={{ marginTop: space.lg }}>
            <Button title="Reset app (wipe key & data)" kind="danger" onPress={confirmReset} />
          </View>
        </Card>

        <Card>
          <Text style={{ ...typography.body, fontWeight: '600', marginBottom: space.sm }}>About</Text>
          <Note>
            sops-pass mobile — decrypts a sops (age + AES-256-GCM) YAML password store entirely on-device{' '}
            {app.identity
              ? app.isPostQuantum
                ? 'using your hybrid post-quantum ML-KEM-768 + X25519 key.'
                : 'using your classical X25519 key (post-quantum upgrade available above).'
              : 'using hybrid post-quantum ML-KEM-768 + X25519 keys (classical X25519 also supported).'}
            {' '}The private key is kept in Android Keystore-backed secure storage. No plaintext ever leaves the device.
          </Note>
        </Card>
        </ScrollView>
      </KeyboardAvoidingView>
    </Screen>
  );
}

const styles = StyleSheet.create({
  bold: { fontWeight: '700', color: colors.text },
  keyHeaderRow: { flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center', marginBottom: space.sm },
  switchRow: { flexDirection: 'row', alignItems: 'center' },
  monoBox: {
    backgroundColor: colors.bgElevated,
    borderRadius: 8,
    borderWidth: 1,
    borderColor: colors.border,
    padding: space.md,
    marginTop: space.xs,
  },
});
