import { Redirect, useRouter } from 'expo-router';
import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { FlatList, RefreshControl, ScrollView, StyleSheet, Text, TextInput, View } from 'react-native';
import { useApp } from '../state/AppContext';
import { Badge, Button, Card, Header, ListRow, Note, Screen, SCROLL_SCREEN_EDGES, useSafeInsets } from '../ui/kit';
import { radii, space, touchTarget, useAppTheme } from '../ui/theme';

function timeAgo(ts: number): string {
  const s = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (s < 60) return `${s}s ago`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}

export default function VaultScreen() {
  const app = useApp();
  const router = useRouter();
  const theme = useAppTheme();
  const insets = useSafeInsets();
  const [q, setQ] = useState('');
  const [searchFocused, setSearchFocused] = useState(false);

  useEffect(() => {
    if (app.ready && app.identity && !app.locked) void app.refresh();
  }, [app.ready, app.identity, app.locked]); // only on boot / key change / unlock

  const entries = useMemo(() => {
    const all = app.vault?.entries ?? [];
    const needle = q.trim().toLowerCase();
    if (!needle) return all;
    return all.filter((e) => e.path.toLowerCase().includes(needle));
  }, [app.vault, q]);

  if (!app.ready) {
    return (
      <Screen>
        <Header title="sops-pass" />
        <View style={styles.center}>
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
  if (!app.identity) return <Redirect href="/setup" />;
  if (app.locked) return <LockScreen />;

  const vault = app.vault;
  const cacheLabel = vault
    ? vault.fromCache
      ? vault.syncedAt > 0
        ? `cache ${timeAgo(vault.syncedAt)}`
        : 'cached'
      : `synced ${timeAgo(vault.syncedAt)}`
    : '';
  const subtitle = vault
    ? `${vault.entries.length} entries · ${cacheLabel}` +
      (vault.sha ? ` · ${vault.sha.slice(0, 7)}` : '')
    : app.syncing
      ? 'syncing…'
      : 'no data yet';

  const listBottomPadding = vault?.fromCache
    ? space.lg
    : Math.max(space.xxl, insets.bottom + space.lg);
  const footerBottomPadding = Math.max(space.sm, insets.bottom + space.xs);

  return (
    <Screen edges={vault ? SCROLL_SCREEN_EDGES : undefined}>
      <Header
        title="sops-pass"
        subtitle={subtitle}
        right={
          <View style={styles.headerActions}>
            {vault ? (
              <Button
                title="+"
                accessibilityLabel="Add entry"
                onPress={() => router.push('/add')}
                small
                kind="primary"
              />
            ) : null}
            <Button
              title={app.syncing ? '…' : 'Sync'}
              accessibilityLabel={app.syncing ? 'Syncing' : 'Sync'}
              onPress={() => void app.refresh()}
              small
              loading={app.syncing}
              kind="secondary"
            />
            <Button
              title="⚙"
              accessibilityLabel="Settings"
              onPress={() => router.push('/settings')}
              small
              kind="ghost"
            />
          </View>
        }
      />

      {app.syncError ? (
        <View style={styles.bannerWrap}>
          <Card style={[styles.errorCard, { borderColor: theme.colors.danger }]}>
            <Text
              style={[theme.type.sectionTitle, { color: theme.colors.danger, marginBottom: space.xs }]}
              allowFontScaling
              maxFontSizeMultiplier={theme.fontScale.content}
            >
              Sync failed
            </Text>
            <Note tone="dim">{app.syncError}</Note>
            <View style={styles.actionRow}>
              <Button title="Retry" onPress={() => void app.refresh()} small kind="secondary" />
              <Button title="Settings" onPress={() => router.push('/settings')} small kind="ghost" />
            </View>
          </Card>
        </View>
      ) : null}

      {!vault && !app.syncing ? (
        <View style={styles.emptyWrap}>
          <Card>
            <Text
              style={[theme.type.sectionTitle, styles.cardHeading]}
              allowFontScaling
              maxFontSizeMultiplier={theme.fontScale.content}
            >
              No vault yet
            </Text>
            <Note>
              The encrypted store is pulled from GitHub, decrypted on this device, and cached offline. Make sure this
              device's key was added with `sops updatekeys` first, then sync.
            </Note>
            <View style={styles.actionRow}>
              <Button title="Sync now" onPress={() => void app.refresh()} small />
              <Button title="Settings" onPress={() => router.push('/settings')} small kind="ghost" />
            </View>
          </Card>
        </View>
      ) : null}

      {vault ? (
        <>
          <View style={styles.searchWrap}>
            <View
              style={[
                styles.searchBar,
                {
                  backgroundColor: theme.colors.bgElevated,
                  borderColor: searchFocused ? theme.colors.accent : theme.colors.border,
                },
              ]}
            >
              <Text
                style={[theme.type.body, { color: theme.colors.faint }]}
                allowFontScaling
                maxFontSizeMultiplier={theme.fontScale.fixed}
                accessibilityElementsHidden
                importantForAccessibility="no"
              >
                ⌕
              </Text>
              <SearchInput value={q} onChange={setQ} onFocusChange={setSearchFocused} />
            </View>
          </View>
          <FlatList
            data={entries}
            keyExtractor={(item) => item.path}
            contentContainerStyle={[styles.listContent, { paddingBottom: listBottomPadding }]}
            keyboardShouldPersistTaps="handled"
            refreshControl={
              <RefreshControl
                refreshing={app.syncing}
                onRefresh={() => void app.refresh()}
                tintColor={theme.colors.accent}
                colors={[theme.colors.accent]}
                progressBackgroundColor={theme.colors.bgElevated}
              />
            }
            renderItem={({ item }) => (
              <ListRow
                title={item.path}
                onPress={() => router.push({ pathname: '/entry', params: { path: item.path } })}
              />
            )}
            ListEmptyComponent={
              <View style={styles.emptySearch}>
                <Note>No entries match "{q}".</Note>
              </View>
            }
          />
          {vault.fromCache ? (
            <View style={[styles.cacheFooter, { paddingBottom: footerBottomPadding }]}>
              <Badge text="offline cache — pull to sync" tone="warn" />
            </View>
          ) : null}
        </>
      ) : null}
    </Screen>
  );
}

function SearchInput({
  value,
  onChange,
  onFocusChange,
}: {
  value: string;
  onChange: (v: string) => void;
  onFocusChange: (focused: boolean) => void;
}) {
  const theme = useAppTheme();
  return (
    <TextInput
      value={value}
      onChangeText={onChange}
      placeholder="search entries…"
      placeholderTextColor={theme.colors.faint}
      selectionColor={theme.colors.accent}
      accessibilityLabel="Search vault entries"
      style={[styles.searchInput, theme.type.body]}
      autoCapitalize="none"
      autoCorrect={false}
      allowFontScaling
      maxFontSizeMultiplier={theme.fontScale.control}
      onFocus={() => onFocusChange(true)}
      onBlur={() => onFocusChange(false)}
    />
  );
}

function LockScreen() {
  const app = useApp();
  const theme = useAppTheme();
  const [unlocking, setUnlocking] = useState(false);
  const inFlightRef = useRef(false);
  const attemptedRef = useRef(false);

  const doUnlock = useCallback(async () => {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    setUnlocking(true);
    try {
      await app.unlock();
    } finally {
      inFlightRef.current = false;
      setUnlocking(false);
    }
  }, [app]);

  useEffect(() => {
    if (attemptedRef.current) return;
    attemptedRef.current = true;
    void doUnlock();
  }, [doUnlock]);

  return (
    <Screen>
      <ScrollView contentContainerStyle={styles.lockScroll} keyboardShouldPersistTaps="handled">
        <Text
          style={[theme.type.heroIcon, styles.lockIcon]}
          allowFontScaling
          maxFontSizeMultiplier={theme.fontScale.fixed}
          accessibilityElementsHidden
          importantForAccessibility="no"
        >
          🔒
        </Text>
        <Text
          style={[theme.type.title, styles.lockTitle]}
          allowFontScaling
          maxFontSizeMultiplier={theme.fontScale.control}
        >
          Locked
        </Text>
        <Text
          style={[theme.type.subtitle, styles.lockSubtitle]}
          allowFontScaling
          maxFontSizeMultiplier={theme.fontScale.content}
        >
          Unlock to view your password store.
        </Text>
        <Button title="Unlock" onPress={() => void doUnlock()} loading={unlocking} disabled={unlocking} />
      </ScrollView>
    </Screen>
  );
}

const styles = StyleSheet.create({
  center: {
    flex: 1,
    alignItems: 'center',
    justifyContent: 'center',
    padding: space.xl,
  },
  lockScroll: {
    flexGrow: 1,
    alignItems: 'center',
    justifyContent: 'center',
    padding: space.xl,
  },
  lockIcon: { marginBottom: space.md },
  lockTitle: { marginBottom: space.xs },
  lockSubtitle: {
    marginBottom: space.xl,
    textAlign: 'center',
    paddingHorizontal: space.xl,
  },
  headerActions: { flexDirection: 'row', gap: space.sm },
  bannerWrap: { paddingHorizontal: space.lg, paddingBottom: space.sm },
  errorCard: { marginBottom: space.sm },
  emptyWrap: { paddingHorizontal: space.lg },
  cardHeading: { marginBottom: space.sm },
  actionRow: { flexDirection: 'row', gap: space.sm, marginTop: space.md, flexWrap: 'wrap' },
  searchWrap: { paddingHorizontal: space.lg, paddingBottom: space.sm },
  searchBar: {
    minHeight: touchTarget.min,
    flexDirection: 'row',
    alignItems: 'center',
    gap: space.sm,
    borderWidth: 1,
    borderRadius: radii.sm,
    paddingHorizontal: space.md,
  },
  searchInput: {
    flex: 1,
    minHeight: touchTarget.min,
    paddingVertical: space.sm,
  },
  listContent: {
    flexGrow: 1,
    paddingHorizontal: space.lg,
  },
  emptySearch: { paddingTop: space.xl },
  cacheFooter: {
    paddingHorizontal: space.lg,
    paddingTop: space.xs,
    flexDirection: 'row',
    gap: space.sm,
  },
});
