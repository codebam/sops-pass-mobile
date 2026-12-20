import { CameraView, useCameraPermissions, type BarcodeScanningResult } from 'expo-camera';
import { useRouter } from 'expo-router';
import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AppState,
  KeyboardAvoidingView,
  Linking,
  Platform,
  ScrollView,
  StyleSheet,
  Text,
  View,
} from 'react-native';
import { GitHubConflictError } from '../lib/github';
import {
  buildOtpauthUri,
  InvalidTotpSecretError,
  mapScannedOtpauthToEntry,
  type OtpauthParams,
  type ScannedTotpEntry,
} from '../lib/totp';
import { buildEntryPath } from '../lib/types';
import { useApp } from '../state/AppContext';
import {
  Badge,
  Button,
  Card,
  Field,
  Header,
  Mono,
  Note,
  Screen,
  SCROLL_SCREEN_EDGES,
  useSafeInsets,
} from '../ui/kit';
import { radii, space, useAppTheme } from '../ui/theme';

type EntryKind = 'password' | 'totp';
type TotpInputMode = 'manual' | 'scan';

const ALGORITHMS: readonly OtpauthParams['algorithm'][] = ['SHA1', 'SHA256', 'SHA512'];

export default function AddEntryScreen() {
  const app = useApp();
  const router = useRouter();
  const theme = useAppTheme();
  const insets = useSafeInsets();

  const [kind, setKind] = useState<EntryKind>('password');
  const [totpMode, setTotpMode] = useState<TotpInputMode>('manual');

  // Password manual form
  const [site, setSite] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);

  // TOTP manual form
  const [issuer, setIssuer] = useState('');
  const [account, setAccount] = useState('');
  const [totpSecret, setTotpSecret] = useState('');
  const [showSecret, setShowSecret] = useState(false);
  const [algorithm, setAlgorithm] = useState<OtpauthParams['algorithm']>('SHA1');
  const [digitsText, setDigitsText] = useState('6');
  const [periodText, setPeriodText] = useState('30');

  // TOTP QR scanner & confirmation preview
  const [scanned, setScanned] = useState<ScannedTotpEntry | null>(null);
  const [scannedPath, setScannedPath] = useState('');
  const [scanError, setScanError] = useState<string | null>(null);
  const [cameraMountError, setCameraMountError] = useState<string | null>(null);
  const lastInvalidScanAtRef = useRef(0);

  // Submission status
  const [error, setError] = useState<string | null>(null);
  const [isConflict, setIsConflict] = useState(false);

  // Hide revealed secrets when locked or backgrounded.
  useEffect(() => {
    if (app.locked) {
      setShowPassword(false);
      setShowSecret(false);
    }
  }, [app.locked]);

  useEffect(() => {
    const sub = AppState.addEventListener('change', (state) => {
      if (state !== 'active') {
        setShowPassword(false);
        setShowSecret(false);
      }
    });
    return () => sub.remove();
  }, []);

  const canWrite = Boolean(app.vault && app.vault.sha && !app.locked);
  const busy = app.saving || app.syncing;

  const passwordPathPreview = useMemo(() => buildEntryPath(site, username), [site, username]);
  const totpPathPreview = useMemo(() => buildEntryPath(issuer, account), [issuer, account]);

  const switchKind = (next: EntryKind) => {
    setKind(next);
    setError(null);
    setIsConflict(false);
  };

  const switchTotpMode = (next: TotpInputMode) => {
    setTotpMode(next);
    setScanError(null);
    setCameraMountError(null);
    setError(null);
    setIsConflict(false);
    if (next === 'manual') {
      setScanned(null);
      setScannedPath('');
    }
  };

  const submitEntry = useCallback(
    async (entryPath: string, value: string) => {
      setError(null);
      setIsConflict(false);
      try {
        await app.addEntry(entryPath, value);
        // Clear secret fields before leaving the screen.
        setPassword('');
        setTotpSecret('');
        setScanned(null);
        setScannedPath('');
        router.back();
      } catch (e) {
        if (e instanceof GitHubConflictError) {
          setIsConflict(true);
          setError(e.message);
        } else {
          setError(e instanceof Error ? e.message : 'Failed to save entry.');
        }
      }
    },
    [app, router],
  );

  const handleSavePassword = async () => {
    setError(null);
    setIsConflict(false);
    const entryPath = buildEntryPath(site, username);
    if (!entryPath) {
      setError('Enter a site or service name.');
      return;
    }
    if (!password) {
      setError('Enter a password.');
      return;
    }
    await submitEntry(entryPath, password);
  };

  const handleSaveManualTotp = async () => {
    setError(null);
    setIsConflict(false);
    const entryPath = buildEntryPath(issuer, account);
    if (!entryPath) {
      setError('Enter an issuer or service name.');
      return;
    }
    const digitsRaw = digitsText.trim();
    if (!/^\d+$/.test(digitsRaw)) {
      setError('Digits must be a whole number between 6 and 10.');
      return;
    }
    const periodRaw = periodText.trim();
    if (!/^\d+$/.test(periodRaw)) {
      setError('Period must be a positive number of seconds.');
      return;
    }
    let uri: string;
    try {
      uri = buildOtpauthUri({
        secret: totpSecret,
        issuer: issuer.trim(),
        account: account.trim(),
        digits: Number(digitsRaw),
        period: Number(periodRaw),
        algorithm,
      });
    } catch (e) {
      if (e instanceof InvalidTotpSecretError) {
        setError(e.message);
      } else {
        setError(e instanceof Error ? e.message : 'Invalid TOTP configuration.');
      }
      return;
    }
    await submitEntry(entryPath, uri);
  };

  const handleBarcodeScanned = useCallback((result: BarcodeScanningResult) => {
    const mapped = mapScannedOtpauthToEntry(result.data ?? '');
    if (!mapped) {
      const now = Date.now();
      if (now - lastInvalidScanAtRef.current > 800) {
        lastInvalidScanAtRef.current = now;
        setScanError(
          'That QR code is not a valid TOTP (otpauth://totp/...) code. Point the camera at an authenticator QR code.',
        );
      }
      return;
    }
    setScanError(null);
    setError(null);
    setIsConflict(false);
    setScanned(mapped);
    setScannedPath(mapped.path);
  }, []);

  const handleConfirmScanned = async () => {
    if (!scanned) return;
    setError(null);
    setIsConflict(false);
    const finalPath = scannedPath.trim();
    if (!finalPath) {
      setError('Enter a vault path for this TOTP entry.');
      return;
    }
    await submitEntry(finalPath, scanned.uri);
  };

  const scrollBottomPadding = Math.max(space.xxl, insets.bottom + space.lg);

  return (
    <Screen edges={SCROLL_SCREEN_EDGES}>
      <Header title="Add entry" onBack={() => router.back()} />
      <KeyboardAvoidingView style={styles.flex} behavior={Platform.OS === 'ios' ? 'padding' : 'height'}>
        <ScrollView
          contentContainerStyle={[styles.scrollContent, { paddingBottom: scrollBottomPadding }]}
          keyboardShouldPersistTaps="handled"
        >
          {!canWrite ? (
            <Card style={{ borderColor: theme.colors.warn }}>
              <Text
                style={[theme.type.sectionTitle, { color: theme.colors.warn, marginBottom: space.xs }]}
                allowFontScaling
                maxFontSizeMultiplier={theme.fontScale.content}
              >
                Sync required before adding
              </Text>
              <Note>
                Sync your vault with GitHub first so new entries are saved safely against the latest remote revision.
              </Note>
              <View style={[styles.actionRow, styles.topGapMd]}>
                <Button
                  title="Sync now"
                  onPress={() => void app.refresh()}
                  loading={app.syncing}
                  disabled={busy}
                  small
                />
              </View>
            </Card>
          ) : null}

          <Card>
            <Text
              style={[theme.type.label, styles.labelGap]}
              allowFontScaling
              maxFontSizeMultiplier={theme.fontScale.content}
            >
              Entry type
            </Text>
            <View style={styles.segmentRow}>
              <Button
                title="Password"
                kind={kind === 'password' ? 'primary' : 'secondary'}
                onPress={() => switchKind('password')}
                disabled={busy}
                small
                style={styles.segmentBtn}
              />
              <Button
                title="TOTP"
                kind={kind === 'totp' ? 'primary' : 'secondary'}
                onPress={() => switchKind('totp')}
                disabled={busy}
                small
                style={styles.segmentBtn}
              />
            </View>
          </Card>

          {kind === 'password' ? (
            <Card>
              <Text
                style={[theme.type.sectionTitle, styles.sectionHeading]}
                allowFontScaling
                maxFontSizeMultiplier={theme.fontScale.content}
              >
                New password
              </Text>
              <Field
                label="site / service"
                placeholder="google.com"
                value={site}
                onChangeText={setSite}
                editable={!busy}
              />
              <Field
                label="username (optional)"
                placeholder="alice@example.com"
                value={username}
                onChangeText={setUsername}
                editable={!busy}
              />
              <Field
                label="password"
                placeholder="Enter password"
                value={password}
                onChangeText={setPassword}
                secureTextEntry={!showPassword}
                editable={!busy}
              />
              <View style={styles.inlineRow}>
                <Button
                  title={showPassword ? 'Hide password' : 'Show password'}
                  kind="ghost"
                  small
                  onPress={() => setShowPassword((v) => !v)}
                  disabled={busy}
                />
              </View>
              {passwordPathPreview ? (
                <View style={styles.pathPreview}>
                  <Text
                    style={theme.type.label}
                    allowFontScaling
                    maxFontSizeMultiplier={theme.fontScale.content}
                  >
                    vault path
                  </Text>
                  <Mono numberOfLines={2}>{passwordPathPreview}</Mono>
                </View>
              ) : null}
              <View style={styles.topGapMd}>
                <Button
                  title="Encrypt & save"
                  onPress={() => void handleSavePassword()}
                  loading={app.saving}
                  disabled={!canWrite || busy}
                />
              </View>
            </Card>
          ) : (
            <>
              <Card>
                <Text
                  style={[theme.type.label, styles.labelGap]}
                  allowFontScaling
                  maxFontSizeMultiplier={theme.fontScale.content}
                >
                  TOTP setup method
                </Text>
                <View style={styles.segmentRow}>
                  <Button
                    title="Scan QR"
                    kind={totpMode === 'scan' ? 'primary' : 'secondary'}
                    onPress={() => switchTotpMode('scan')}
                    disabled={busy}
                    small
                    style={styles.segmentBtn}
                  />
                  <Button
                    title="Manual"
                    kind={totpMode === 'manual' ? 'primary' : 'secondary'}
                    onPress={() => switchTotpMode('manual')}
                    disabled={busy}
                    small
                    style={styles.segmentBtn}
                  />
                </View>
              </Card>

              {totpMode === 'manual' ? (
                <Card>
                  <Text
                    style={[theme.type.sectionTitle, styles.sectionHeading]}
                    allowFontScaling
                    maxFontSizeMultiplier={theme.fontScale.content}
                  >
                    Manual TOTP entry
                  </Text>
                  <Field
                    label="issuer / service"
                    placeholder="GitHub"
                    value={issuer}
                    onChangeText={setIssuer}
                    editable={!busy}
                  />
                  <Field
                    label="account label (optional)"
                    placeholder="alice@example.com"
                    value={account}
                    onChangeText={setAccount}
                    editable={!busy}
                  />
                  <Field
                    label="secret key (base32)"
                    placeholder="JBSWY3DPEHPK3PXP"
                    value={totpSecret}
                    onChangeText={setTotpSecret}
                    secureTextEntry={!showSecret}
                    editable={!busy}
                  />
                  <View style={styles.inlineRow}>
                    <Button
                      title={showSecret ? 'Hide secret' : 'Show secret'}
                      kind="ghost"
                      small
                      onPress={() => setShowSecret((v) => !v)}
                      disabled={busy}
                    />
                  </View>

                  <Text
                    style={[theme.type.label, styles.labelGap, styles.topGapMd]}
                    allowFontScaling
                    maxFontSizeMultiplier={theme.fontScale.content}
                  >
                    algorithm
                  </Text>
                  <View style={styles.segmentRow}>
                    {ALGORITHMS.map((alg) => (
                      <Button
                        key={alg}
                        title={alg}
                        kind={algorithm === alg ? 'primary' : 'secondary'}
                        onPress={() => setAlgorithm(alg)}
                        disabled={busy}
                        small
                        style={styles.segmentBtn}
                      />
                    ))}
                  </View>

                  <View style={[styles.rowFields, styles.topGapMd]}>
                    <Field
                      label="digits"
                      value={digitsText}
                      onChangeText={setDigitsText}
                      keyboardType="number-pad"
                      placeholder="6"
                      editable={!busy}
                      style={styles.segmentBtn}
                    />
                    <Field
                      label="period (s)"
                      value={periodText}
                      onChangeText={setPeriodText}
                      keyboardType="number-pad"
                      placeholder="30"
                      editable={!busy}
                      style={styles.segmentBtn}
                    />
                  </View>

                  {totpPathPreview ? (
                    <View style={styles.pathPreview}>
                      <Text
                        style={theme.type.label}
                        allowFontScaling
                        maxFontSizeMultiplier={theme.fontScale.content}
                      >
                        vault path
                      </Text>
                      <Mono numberOfLines={2}>{totpPathPreview}</Mono>
                    </View>
                  ) : null}

                  <View style={styles.topGapMd}>
                    <Button
                      title="Encrypt & save TOTP"
                      onPress={() => void handleSaveManualTotp()}
                      loading={app.saving}
                      disabled={!canWrite || busy}
                    />
                  </View>
                </Card>
              ) : scanned ? (
                <Card>
                  <View style={styles.previewHeader}>
                    <Text
                      style={theme.type.sectionTitle}
                      allowFontScaling
                      maxFontSizeMultiplier={theme.fontScale.content}
                    >
                      Confirm scanned TOTP
                    </Text>
                    <Badge text="QR parsed" tone="ok" />
                  </View>
                  <Note style={styles.topGapXs}>
                    Verify the scanned details below before encrypting and pushing to your vault.
                  </Note>
                  <View
                    style={[
                      styles.previewBox,
                      { backgroundColor: theme.colors.bgElevated, borderColor: theme.colors.border },
                    ]}
                  >
                    <PreviewRow label="Issuer" value={scanned.issuer || '—'} />
                    <PreviewRow label="Account" value={scanned.account || '—'} />
                    <PreviewRow label="Algorithm" value={scanned.algorithm} />
                    <PreviewRow label="Digits" value={String(scanned.digits)} />
                    <PreviewRow label="Period" value={`${scanned.period}s`} />
                  </View>
                  <Field
                    label="vault path"
                    placeholder="issuer/account"
                    value={scannedPath}
                    onChangeText={setScannedPath}
                    editable={!busy}
                    style={styles.topGapMd}
                  />
                  <View style={[styles.actionRow, styles.topGapXs]}>
                    <Button
                      title="Confirm & save"
                      onPress={() => void handleConfirmScanned()}
                      loading={app.saving}
                      disabled={!canWrite || busy}
                    />
                    <Button
                      title="Scan again"
                      kind="secondary"
                      onPress={() => {
                        setScanned(null);
                        setScannedPath('');
                        setScanError(null);
                        setError(null);
                        setIsConflict(false);
                      }}
                      disabled={busy}
                      small
                    />
                    <Button
                      title="Enter manually"
                      kind="ghost"
                      onPress={() => switchTotpMode('manual')}
                      disabled={busy}
                      small
                    />
                  </View>
                </Card>
              ) : (
                <QrScannerCard
                  scanError={scanError}
                  cameraMountError={cameraMountError}
                  onMountError={(msg) => setCameraMountError(msg)}
                  onBarcodeScanned={handleBarcodeScanned}
                  onSwitchManual={() => switchTotpMode('manual')}
                />
              )}
            </>
          )}

          {error ? (
            <Card style={{ borderColor: theme.colors.danger }}>
              <Text
                style={[theme.type.sectionTitle, { color: theme.colors.danger, marginBottom: space.xs }]}
                allowFontScaling
                maxFontSizeMultiplier={theme.fontScale.content}
              >
                {isConflict ? 'Remote vault changed' : 'Could not save entry'}
              </Text>
              <Note tone="danger">{error}</Note>
              {isConflict ? (
                <View style={[styles.actionRow, styles.topGapMd]}>
                  <Button
                    title="Sync now"
                    kind="secondary"
                    small
                    loading={app.syncing}
                    disabled={busy}
                    onPress={() => void app.refresh()}
                  />
                </View>
              ) : null}
            </Card>
          ) : null}
        </ScrollView>
      </KeyboardAvoidingView>
    </Screen>
  );
}

function PreviewRow({ label, value }: { label: string; value: string }) {
  const theme = useAppTheme();
  return (
    <View style={styles.previewRow}>
      <Text
        style={theme.type.label}
        allowFontScaling
        maxFontSizeMultiplier={theme.fontScale.content}
      >
        {label}
      </Text>
      <Text
        style={[theme.type.body, styles.previewVal]}
        numberOfLines={1}
        allowFontScaling
        maxFontSizeMultiplier={theme.fontScale.content}
      >
        {value}
      </Text>
    </View>
  );
}

function QrScannerCard({
  scanError,
  cameraMountError,
  onMountError,
  onBarcodeScanned,
  onSwitchManual,
}: {
  scanError: string | null;
  cameraMountError: string | null;
  onMountError: (msg: string) => void;
  onBarcodeScanned: (result: BarcodeScanningResult) => void;
  onSwitchManual: () => void;
}) {
  const theme = useAppTheme();
  const [permission, requestPermission] = useCameraPermissions();

  if (!permission) {
    return (
      <Card>
        <Text
          style={[theme.type.sectionTitle, styles.sectionHeading]}
          allowFontScaling
          maxFontSizeMultiplier={theme.fontScale.content}
        >
          Checking camera permission…
        </Text>
        <Note>Preparing the QR scanner.</Note>
        <View style={[styles.actionRow, styles.topGapMd]}>
          <Button title="Enter manually" kind="secondary" small onPress={onSwitchManual} />
        </View>
      </Card>
    );
  }

  if (!permission.granted) {
    const canAsk = permission.canAskAgain;
    return (
      <Card>
        <Text
          style={[theme.type.sectionTitle, styles.sectionHeading]}
          allowFontScaling
          maxFontSizeMultiplier={theme.fontScale.content}
        >
          {canAsk ? 'Camera access needed' : 'Camera permission denied'}
        </Text>
        <Note>
          {canAsk
            ? 'Allow camera access to scan authenticator QR codes. Scanned codes stay on this device.'
            : 'Camera permission was denied. Enable camera access in device settings, or enter your TOTP key manually.'}
        </Note>
        <View style={[styles.actionRow, styles.topGapMd]}>
          {canAsk ? (
            <Button title="Allow camera" onPress={() => void requestPermission()} small />
          ) : Platform.OS !== 'web' ? (
            <Button title="Open settings" kind="secondary" onPress={() => void Linking.openSettings()} small />
          ) : null}
          <Button
            title="Enter manually"
            kind={canAsk ? 'secondary' : 'primary'}
            onPress={onSwitchManual}
            small
          />
        </View>
      </Card>
    );
  }

  if (cameraMountError) {
    return (
      <Card style={{ borderColor: theme.colors.danger }}>
        <Text
          style={[theme.type.sectionTitle, { color: theme.colors.danger, marginBottom: space.xs }]}
          allowFontScaling
          maxFontSizeMultiplier={theme.fontScale.content}
        >
          Camera unavailable
        </Text>
        <Note tone="danger">{cameraMountError}</Note>
        <View style={[styles.actionRow, styles.topGapMd]}>
          <Button title="Enter manually" onPress={onSwitchManual} small />
        </View>
      </Card>
    );
  }

  return (
    <Card>
      <Text
        style={[theme.type.sectionTitle, styles.sectionHeading]}
        allowFontScaling
        maxFontSizeMultiplier={theme.fontScale.content}
      >
        Scan TOTP QR code
      </Text>
      <Note>Point the camera at an otpauth:// authenticator QR code.</Note>
      <View
        style={[
          styles.cameraFrame,
          { backgroundColor: theme.colors.bgElevated, borderColor: theme.colors.border },
        ]}
      >
        <CameraView
          style={styles.camera}
          facing="back"
          barcodeScannerSettings={{ barcodeTypes: ['qr'] }}
          onBarcodeScanned={onBarcodeScanned}
          onMountError={(e) => onMountError(e.message || 'Camera failed to start.')}
        />
      </View>
      {scanError ? (
        <Note tone="warn" style={styles.topGapSm}>
          {scanError}
        </Note>
      ) : null}
      <View style={[styles.actionRow, styles.topGapMd]}>
        <Button title="Enter manually" kind="ghost" small onPress={onSwitchManual} />
      </View>
    </Card>
  );
}

const styles = StyleSheet.create({
  flex: { flex: 1 },
  scrollContent: {
    paddingHorizontal: space.lg,
    paddingTop: 0,
  },
  sectionHeading: { marginBottom: space.md },
  labelGap: { marginBottom: space.xs },
  segmentRow: {
    flexDirection: 'row',
    gap: space.sm,
  },
  segmentBtn: {
    flex: 1,
  },
  rowFields: {
    flexDirection: 'row',
    gap: space.sm,
  },
  inlineRow: {
    flexDirection: 'row',
    alignItems: 'center',
    marginTop: -space.xs,
    marginBottom: space.xs,
  },
  pathPreview: {
    marginTop: space.sm,
    gap: space.xs,
  },
  actionRow: {
    flexDirection: 'row',
    gap: space.sm,
    flexWrap: 'wrap',
  },
  previewHeader: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    gap: space.sm,
  },
  previewBox: {
    borderRadius: radii.sm,
    borderWidth: 1,
    padding: space.md,
    marginTop: space.md,
    gap: space.sm,
  },
  previewRow: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    gap: space.md,
  },
  previewVal: {
    flexShrink: 1,
    textAlign: 'right',
  },
  cameraFrame: {
    height: 280,
    borderRadius: radii.md,
    borderWidth: 1,
    overflow: 'hidden',
    marginTop: space.md,
  },
  camera: {
    flex: 1,
  },
  topGapXs: { marginTop: space.xs },
  topGapSm: { marginTop: space.sm },
  topGapMd: { marginTop: space.md },
});
