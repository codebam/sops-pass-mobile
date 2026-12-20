import * as LocalAuthentication from 'expo-local-authentication';
import { StatusBar } from 'expo-status-bar';
import * as SystemUI from 'expo-system-ui';
import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  BackHandler,
  Platform,
  Pressable,
  SectionList,
  StyleSheet,
  Text,
  TextInput,
  View,
} from 'react-native';
import { SafeAreaProvider } from 'react-native-safe-area-context';
import {
  extractAutofillPayload,
  isKnownBrowserPackage,
  rankAutofillEntries,
  type MatchKind,
  type RankedCredential,
} from '../lib/autofill';
import {
  cancelAutofill,
  completeAutofill,
  getAutofillRequest,
  type AutofillRequestInfo,
} from '../lib/autofillBridge';
import { AppProvider, useApp } from '../state/AppContext';
import { Badge, Button, Card, Header, Note, Screen } from '../ui/kit';
import { colors, radii, space, type as typography } from '../ui/theme';

function matchLabel(kind: MatchKind): string | null {
  switch (kind) {
    case 'exact-domain':
      return 'Exact match';
    case 'subdomain':
      return 'Subdomain';
    case 'app-package':
      return 'App match';
    case 'substring':
      return 'Match';
    default:
      return null;
  }
}

export function AutofillRoot(props?: { sessionId?: string }) {
  useEffect(() => {
    if (Platform.OS !== 'web') void SystemUI.setBackgroundColorAsync(colors.bg);
  }, []);

  return (
    <SafeAreaProvider>
      <AppProvider>
        <StatusBar style="light" />
        <AutofillPicker sessionId={props?.sessionId ?? null} />
      </AppProvider>
    </SafeAreaProvider>
  );
}

function AutofillPicker({ sessionId }: { sessionId: string | null }) {
  const app = useApp();
  const [request, setRequest] = useState<AutofillRequestInfo | null>(null);
  const [query, setQuery] = useState('');
  const [errorNote, setErrorNote] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [sessionUnlocked, setSessionUnlocked] = useState(false);
  const authInFlight = useRef(false);
  const autoUnlockAttempted = useRef(false);
  const autoSyncAttempted = useRef(false);

  const isLocked = app.locked || !sessionUnlocked;

  useEffect(() => {
    let mounted = true;
    void getAutofillRequest(sessionId).then((req) => {
      if (mounted) setRequest(req);
    });
    return () => {
      mounted = false;
    };
  }, [sessionId]);

  useEffect(() => {
    if (Platform.OS !== 'android') return;
    const sub = BackHandler.addEventListener('hardwareBackPress', () => {
      void cancelAutofill(sessionId).catch(() => {});
      return true;
    });
    return () => sub.remove();
  }, [sessionId]);

  const authenticateForAutofill = useCallback(async (): Promise<boolean> => {
    if (authInFlight.current) return false;
    authInFlight.current = true;
    try {
      const level = await LocalAuthentication.getEnrolledLevelAsync();
      if (level === LocalAuthentication.SecurityLevel.NONE) {
        if (app.locked) {
          const ok = await app.unlock();
          if (ok) setSessionUnlocked(true);
          return ok;
        }
        setSessionUnlocked(true);
        return true;
      }
      if (
        app.locked &&
        (level === LocalAuthentication.SecurityLevel.BIOMETRIC_WEAK ||
          level === LocalAuthentication.SecurityLevel.BIOMETRIC_STRONG)
      ) {
        const ok = await app.unlock();
        if (ok) setSessionUnlocked(true);
        return ok;
      }
      const res = await LocalAuthentication.authenticateAsync({
        promptMessage: 'Unlock sops-pass',
        cancelLabel: 'Cancel',
        disableDeviceFallback: false,
      });
      if (!res.success) return false;
      if (app.locked) {
        await app.unlock();
      }
      setSessionUnlocked(true);
      return true;
    } catch {
      return false;
    } finally {
      authInFlight.current = false;
    }
  }, [app.locked, app.unlock]);

  // Always require biometric/device-credential auth once per autofill session,
  // even when lockEnabled is false (the suggestion title is "Unlock sops-pass").
  useEffect(() => {
    if (app.ready && app.identity && isLocked && !autoUnlockAttempted.current) {
      autoUnlockAttempted.current = true;
      void authenticateForAutofill();
    }
  }, [app.ready, app.identity, isLocked, authenticateForAutofill]);

  // If unlocked and we have an identity but no cached vault yet, try syncing once.
  useEffect(() => {
    if (app.ready && app.identity && !isLocked && !app.vault && !app.syncing && !autoSyncAttempted.current) {
      autoSyncAttempted.current = true;
      void app.refresh();
    }
  }, [app.ready, app.identity, isLocked, app.vault, app.syncing, app.refresh]);

  const onCancel = useCallback(() => {
    void cancelAutofill(sessionId).catch(() => {});
  }, [sessionId]);

  const ranked = useMemo(() => {
    const entries = app.vault?.entries ?? [];
    return rankAutofillEntries(
      entries,
      { webDomain: request?.webDomain, appPackage: request?.appPackage },
      query,
    );
  }, [app.vault, request?.webDomain, request?.appPackage, query]);

  const sections = useMemo(() => {
    const matches = ranked.filter((item) => item.score > 0);
    const others = ranked.filter((item) => item.score === 0);
    const out: { title: string; highlighted: boolean; data: RankedCredential[] }[] = [];
    if (matches.length > 0) {
      out.push({ title: 'Suggested matches', highlighted: true, data: matches });
    }
    if (others.length > 0) {
      out.push({
        title: matches.length > 0 ? 'Other entries' : 'All entries',
        highlighted: false,
        data: others,
      });
    }
    return out;
  }, [ranked]);

  const onSelect = useCallback(
    async (item: RankedCredential) => {
      if (submitting) return;
      setErrorNote(null);
      const req = request;
      const includeOtp = Boolean(req?.hasOtp);
      const payload = extractAutofillPayload(item.credential, { includeOtp });

      const fillsUsername = Boolean(req?.hasUsername && payload.username);
      const fillsPassword = Boolean(req?.hasPassword && payload.password);
      const fillsOtp = Boolean(req?.hasOtp && payload.otp);

      if (req?.active && !fillsUsername && !fillsPassword && !fillsOtp) {
        if (req.hasUsername && !req.hasPassword && !req.hasOtp && !payload.username) {
          setErrorNote(`“${item.credential.path}” has no username to fill this field.`);
        } else if (req.hasPassword && !req.hasUsername && !req.hasOtp && !payload.password) {
          setErrorNote(`“${item.credential.path}” has no password to fill this field.`);
        } else {
          setErrorNote(
            `“${item.credential.path}” does not contain a matching field for this form.`,
          );
        }
        return;
      }

      setSubmitting(true);
      try {
        await completeAutofill(
          req?.sessionId ?? sessionId,
          payload.username,
          payload.password,
          payload.otp,
        );
      } catch (e) {
        setSubmitting(false);
        setErrorNote(e instanceof Error ? e.message : String(e));
      }
    },
    [request, sessionId, submitting],
  );

  const isKnownBrowser = isKnownBrowserPackage(request?.appPackage);
  const isInsecureHttp = request?.webScheme?.toLowerCase() === 'http';
  const displayDomain = request?.webDomain
    ? isInsecureHttp
      ? `http://${request.webDomain}`
      : request.webDomain
    : null;
  const showAppPackage = Boolean(request?.appPackage) && (!request?.webDomain || !isKnownBrowser);
  const targetLabel =
    displayDomain && showAppPackage && request?.appPackage
      ? `${displayDomain} (${request.appPackage})`
      : displayDomain || request?.appPackage || 'Autofill request';

  if (!app.ready) {
    return (
      <Screen>
        <Header
          title="sops-pass"
          subtitle={targetLabel}
          right={<Button title="Cancel" kind="ghost" small onPress={onCancel} />}
        />
        <View style={styles.center}>
          <Text style={typography.subtitle}>Loading vault…</Text>
        </View>
      </Screen>
    );
  }

  if (!app.identity) {
    return (
      <Screen>
        <Header
          title="Autofill"
          subtitle={targetLabel}
          right={<Button title="Cancel" kind="ghost" small onPress={onCancel} />}
        />
        <View style={{ padding: space.lg }}>
          <Card>
            <Text style={{ ...typography.body, fontWeight: '600', marginBottom: space.sm }}>
              Vault not set up yet
            </Text>
            <Note>
              Open the sops-pass app to set up your device key and sync your encrypted password store
              before using Android Autofill.
            </Note>
            <View style={{ marginTop: space.md, alignItems: 'flex-start' }}>
              <Button title="Cancel" kind="secondary" small onPress={onCancel} />
            </View>
          </Card>
        </View>
      </Screen>
    );
  }

  if (isLocked) {
    return (
      <Screen>
        <Header
          title="Unlock sops-pass"
          subtitle={targetLabel}
          right={<Button title="Cancel" kind="ghost" small onPress={onCancel} />}
        />
        <View style={styles.center}>
          <Text style={{ fontSize: 40, marginBottom: space.md }}>🔒</Text>
          <Text style={{ ...typography.title, marginBottom: space.xs }}>Vault Locked</Text>
          <Text
            style={{
              ...typography.subtitle,
              marginBottom: space.xl,
              textAlign: 'center',
              paddingHorizontal: space.xl,
            }}
          >
            Authenticate to autofill credentials for {targetLabel}.
          </Text>
          <View style={{ flexDirection: 'row', gap: space.sm }}>
            <Button title="Unlock" onPress={() => void authenticateForAutofill()} />
            <Button title="Cancel" kind="secondary" onPress={onCancel} />
          </View>
        </View>
      </Screen>
    );
  }

  const vault = app.vault;

  return (
    <Screen>
      <Header
        title="Autofill"
        subtitle={targetLabel}
        right={<Button title="Cancel" kind="ghost" small onPress={onCancel} />}
      />

      <View style={styles.contextRow}>
        {displayDomain ? (
          <Badge text={displayDomain} tone={isInsecureHttp ? 'danger' : 'accent'} />
        ) : null}
        {showAppPackage && request?.appPackage ? (
          <Badge text={request.appPackage} tone={displayDomain ? 'warn' : 'accent'} />
        ) : null}
        {request?.hasUsername ? <Badge text="username" tone="dim" /> : null}
        {request?.hasPassword ? <Badge text="password" tone="dim" /> : null}
        {request?.hasOtp ? <Badge text="TOTP" tone="ok" /> : null}
      </View>

      {isInsecureHttp && request?.webDomain ? (
        <View style={{ paddingHorizontal: space.lg, paddingBottom: space.sm }}>
          <Card style={{ borderColor: colors.danger, padding: space.md, marginBottom: 0 }}>
            <Note tone="danger">
              Insecure HTTP connection — credentials sent to {request.webDomain} may be exposed in
              plaintext.
            </Note>
          </Card>
        </View>
      ) : null}

      {errorNote ? (
        <View style={{ paddingHorizontal: space.lg, paddingBottom: space.sm }}>
          <Card style={{ borderColor: colors.danger, padding: space.md, marginBottom: 0 }}>
            <Note tone="danger">{errorNote}</Note>
          </Card>
        </View>
      ) : null}

      {!vault ? (
        <View style={{ padding: space.lg }}>
          <Card>
            <Text style={{ ...typography.body, fontWeight: '600', marginBottom: space.sm }}>
              {app.syncing ? 'Syncing vault…' : 'No cached vault'}
            </Text>
            <Note>
              {app.syncError
                ? app.syncError
                : 'No local vault snapshot is available yet. Sync to fetch and decrypt your store.'}
            </Note>
            <View style={{ flexDirection: 'row', gap: space.sm, marginTop: space.md }}>
              <Button
                title="Sync now"
                small
                loading={app.syncing}
                onPress={() => void app.refresh()}
              />
              <Button title="Cancel" kind="ghost" small onPress={onCancel} />
            </View>
          </Card>
        </View>
      ) : (
        <>
          <View style={{ paddingHorizontal: space.lg, paddingBottom: space.sm }}>
            <View style={styles.searchBar}>
              <Text style={{ color: colors.faint, fontSize: 16 }}>⌕</Text>
              <TextInput
                value={query}
                onChangeText={setQuery}
                placeholder="search all entries…"
                placeholderTextColor={colors.faint}
                style={styles.searchInput}
                autoCapitalize="none"
                autoCorrect={false}
              />
              {query.length > 0 ? (
                <Pressable onPress={() => setQuery('')} hitSlop={8}>
                  <Text style={{ color: colors.dim, fontSize: 14 }}>✕</Text>
                </Pressable>
              ) : null}
            </View>
          </View>

          <SectionList
            sections={sections}
            keyExtractor={(item) => item.credential.path}
            contentContainerStyle={{ paddingHorizontal: space.lg, paddingBottom: space.xxl }}
            keyboardShouldPersistTaps="handled"
            stickySectionHeadersEnabled={false}
            renderSectionHeader={({ section }) => (
              <Text
                style={[
                  styles.sectionHeader,
                  section.highlighted && { color: colors.accent },
                ]}
              >
                {section.title}
              </Text>
            )}
            renderItem={({ item, section }) => {
              const badgeText = matchLabel(item.matchKind);
              return (
                <Pressable
                  disabled={submitting}
                  style={({ pressed }) => [
                    styles.row,
                    section.highlighted && styles.rowHighlighted,
                    pressed && { backgroundColor: colors.bgElevated },
                  ]}
                  onPress={() => void onSelect(item)}
                >
                  <View style={{ flex: 1, gap: 3 }}>
                    <Text style={styles.rowPath} numberOfLines={1}>
                      {item.credential.path}
                    </Text>
                    <View style={styles.rowMeta}>
                      {item.credential.username ? (
                        <Text style={styles.rowUser} numberOfLines={1}>
                          {item.credential.username}
                        </Text>
                      ) : null}
                      {item.credential.otpUri ? <Badge text="TOTP" tone="ok" /> : null}
                      {badgeText ? <Badge text={badgeText} tone="accent" /> : null}
                    </View>
                  </View>
                  <Text style={styles.chev}>›</Text>
                </Pressable>
              );
            }}
            ListEmptyComponent={
              <View style={{ paddingTop: space.xl }}>
                <Note>No entries match &ldquo;{query}&rdquo;.</Note>
              </View>
            }
          />
        </>
      )}
    </Screen>
  );
}

const styles = StyleSheet.create({
  center: { flex: 1, alignItems: 'center', justifyContent: 'center', paddingBottom: 80 },
  contextRow: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    gap: space.xs,
    paddingHorizontal: space.lg,
    paddingBottom: space.sm,
  },
  searchBar: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: space.sm,
    backgroundColor: colors.bgElevated,
    borderWidth: 1,
    borderColor: colors.border,
    borderRadius: radii.sm,
    paddingHorizontal: space.md,
  },
  searchInput: {
    flex: 1,
    color: colors.text,
    fontSize: 15,
    paddingVertical: 9,
  },
  sectionHeader: {
    ...typography.label,
    marginTop: space.md,
    marginBottom: space.xs,
  },
  row: {
    flexDirection: 'row',
    alignItems: 'center',
    paddingVertical: 12,
    paddingHorizontal: space.md,
    marginBottom: space.xs,
    borderRadius: radii.sm,
    backgroundColor: colors.card,
    borderWidth: 1,
    borderColor: colors.border,
  },
  rowHighlighted: {
    backgroundColor: colors.accentSoft,
    borderColor: colors.accent,
  },
  rowPath: {
    color: colors.text,
    fontSize: 15,
    fontWeight: '600',
  },
  rowMeta: {
    flexDirection: 'row',
    alignItems: 'center',
    flexWrap: 'wrap',
    gap: space.xs,
  },
  rowUser: {
    color: colors.dim,
    fontSize: 13,
    flexShrink: 1,
  },
  chev: {
    color: colors.faint,
    fontSize: 18,
    marginLeft: space.sm,
  },
});
