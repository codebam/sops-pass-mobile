import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { AppState } from 'react-native';
import * as LocalAuthentication from 'expo-local-authentication';
import { generateAgeKeyPair, isPqIdentity, recipientForIdentity, type AgeKeyPair } from '../lib/age';
import { decryptSopsYaml } from '../lib/sops';
import { fetchVaultFromGitHub } from '../lib/github';
import { flattenVault, type Vault, type SyncConfig } from '../lib/types';
import * as store from '../lib/storage';
import type { PersistedSettings } from '../lib/storage';

export type { Vault } from '../lib/types';

interface AppApi {
  ready: boolean;
  identity: string | null;
  recipient: string | null;
  isPostQuantum: boolean;
  fallbackIdentity: string | null;
  fallbackRecipient: string | null;
  settings: PersistedSettings;
  token: string;
  vault: Vault | null;
  syncing: boolean;
  syncError: string | null;
  locked: boolean;

  generateKey(): Promise<AgeKeyPair>;
  importKey(identity: string): Promise<string>;
  migrateToPqKey(): Promise<AgeKeyPair>;
  replaceKey(identity: string): Promise<string>;
  clearFallbackKey(): Promise<void>;
  resetKey(): Promise<void>;
  updateSettings(patch: Partial<PersistedSettings>): Promise<void>;
  updateSyncConfig(sync: Partial<SyncConfig>): Promise<void>;
  updateToken(token: string): Promise<void>;
  refresh(): Promise<void>;
  unlock(): Promise<boolean>;
  lockNow(): void;
  wipe(): Promise<void>;
}

const Ctx = createContext<AppApi | null>(null);

export function useApp(): AppApi {
  const v = useContext(Ctx);
  if (!v) throw new Error('useApp outside AppProvider');
  return v;
}

export function AppProvider({ children }: { children: React.ReactNode }) {
  const [ready, setReady] = useState(false);
  const [identity, setIdentity] = useState<string | null>(null);
  const [recipient, setRecipient] = useState<string | null>(null);
  const [fallbackIdentity, setFallbackIdentity] = useState<string | null>(null);
  const [fallbackRecipient, setFallbackRecipient] = useState<string | null>(null);
  const [settings, setSettings] = useState<PersistedSettings>(store.DEFAULT_SETTINGS);
  const [token, setToken] = useState('');
  const [vault, setVault] = useState<Vault | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [syncError, setSyncError] = useState<string | null>(null);
  const [locked, setLocked] = useState(false);

  const settingsRef = useRef(settings);
  settingsRef.current = settings;
  const tokenRef = useRef(token);
  tokenRef.current = token;
  const identityRef = useRef(identity);
  identityRef.current = identity;
  const recipientRef = useRef(recipient);
  recipientRef.current = recipient;
  const fallbackIdentityRef = useRef(fallbackIdentity);
  fallbackIdentityRef.current = fallbackIdentity;
  const syncingRef = useRef(false);

  // --- boot -----------------------------------------------------------------
  useEffect(() => {
    (async () => {
      const [id, fbId, tok, s] = await Promise.all([
        store.loadIdentity(),
        store.loadFallbackIdentity(),
        store.loadToken(),
        store.loadSettings(),
      ]);
      setIdentity(id);
      setFallbackIdentity(fbId);
      setToken(tok);
      setSettings(s);
      if (fbId) {
        try {
          setFallbackRecipient(await recipientForIdentity(fbId));
        } catch {
          setFallbackRecipient(null);
        }
      }
      if (id) {
        let primaryRec: string | null = null;
        try {
          primaryRec = await recipientForIdentity(id);
          setRecipient(primaryRec);
        } catch {
          setRecipient(null);
        }
        setLocked(s.lockEnabled);
        // Instant unlock from the cached ciphertext, if we have it.
        const cached = store.readCachedVault();
        if (cached) {
          try {
            const ids = fbId ? [id, fbId] : [id];
            const dec = await decryptSopsYaml(cached, ids);
            setVault({
              entries: flattenVault(dec.data),
              lastModified: typeof dec.metadata.lastmodified === 'string' ? dec.metadata.lastmodified : undefined,
              sopsVersion: typeof dec.metadata.version === 'string' ? dec.metadata.version : undefined,
              sha: '',
              syncedAt: Date.now(),
              fromCache: true,
            });
            if (fbId && primaryRec && dec.usedRecipient === primaryRec) {
              await store.clearFallbackIdentity();
              setFallbackIdentity(null);
              setFallbackRecipient(null);
            }
          } catch {
            /* corrupt/rotated cache — a network refresh will fix it */
          }
        }
      }
      setReady(true);
    })().catch(() => setReady(true));
  }, []);

  // --- lock on background ---------------------------------------------------
  useEffect(() => {
    const sub = AppState.addEventListener('change', (state) => {
      if (state === 'background' && settingsRef.current.lockEnabled) setLocked(true);
    });
    return () => sub.remove();
  }, []);

  // --- actions --------------------------------------------------------------
  const generateKey = useCallback(async (): Promise<AgeKeyPair> => {
    const kp = await generateAgeKeyPair();
    await store.saveIdentity(kp.identity);
    setIdentity(kp.identity);
    setRecipient(kp.recipient);
    return kp;
  }, []);

  const importKey = useCallback(async (raw: string): Promise<string> => {
    const trimmed = raw.trim();
    const rec = await recipientForIdentity(trimmed); // throws when malformed
    await store.saveIdentity(trimmed);
    setIdentity(trimmed);
    setRecipient(rec);
    return rec;
  }, []);

  /**
   * Generate a fresh post-quantum ML-KEM-768+X25519 key without wiping app data.
   * Keeps the previous identity as a fallback so the vault stays readable until
   * the new `age1pq1...` recipient is added to `.sops.yaml` and synced.
   */
  const migrateToPqKey = useCallback(async (): Promise<AgeKeyPair> => {
    const prevId = identityRef.current;
    const prevRec = recipientRef.current;
    const kp = await generateAgeKeyPair();
    if (prevId) {
      await store.saveFallbackIdentity(prevId);
      setFallbackIdentity(prevId);
      setFallbackRecipient(prevRec ?? (await recipientForIdentity(prevId).catch(() => null)));
    }
    await store.saveIdentity(kp.identity);
    setIdentity(kp.identity);
    setRecipient(kp.recipient);
    return kp;
  }, []);

  /**
   * Replace the active key with an imported identity without wiping token/settings.
   * Preserves the previous identity as a fallback until the new key decrypts the vault.
   */
  const replaceKey = useCallback(async (raw: string): Promise<string> => {
    const trimmed = raw.trim();
    const rec = await recipientForIdentity(trimmed); // throws when malformed
    const prevId = identityRef.current;
    const prevRec = recipientRef.current;
    if (prevId && prevId !== trimmed) {
      await store.saveFallbackIdentity(prevId);
      setFallbackIdentity(prevId);
      setFallbackRecipient(prevRec ?? (await recipientForIdentity(prevId).catch(() => null)));
    }
    await store.saveIdentity(trimmed);
    setIdentity(trimmed);
    setRecipient(rec);
    return rec;
  }, []);

  const clearFallbackKey = useCallback(async () => {
    await store.clearFallbackIdentity();
    setFallbackIdentity(null);
    setFallbackRecipient(null);
  }, []);

  const resetKey = useCallback(async () => {
    await store.wipeAll();
    setIdentity(null);
    setRecipient(null);
    setFallbackIdentity(null);
    setFallbackRecipient(null);
    setVault(null);
    setSyncError(null);
    setToken('');
    setSettings(store.DEFAULT_SETTINGS);
    setLocked(false);
  }, []);

  const updateSettings = useCallback(async (patch: Partial<PersistedSettings>) => {
    const next = { ...settingsRef.current, ...patch, sync: { ...settingsRef.current.sync, ...(patch.sync ?? {}) } };
    await store.saveSettings(next);
    setSettings(next);
  }, []);

  const updateSyncConfig = useCallback(
    async (sync: Partial<SyncConfig>) => updateSettings({ sync: { ...settingsRef.current.sync, ...sync } as SyncConfig }),
    [updateSettings],
  );

  const updateToken = useCallback(async (t: string) => {
    await store.saveToken(t);
    setToken(t);
  }, []);

  const refresh = useCallback(async () => {
    const id = identityRef.current;
    if (!id || syncingRef.current) return;
    syncingRef.current = true;
    setSyncing(true);
    setSyncError(null);
    try {
      const { text, sha } = await fetchVaultFromGitHub(settingsRef.current.sync, tokenRef.current);
      const fbId = fallbackIdentityRef.current;
      const ids = fbId ? [id, fbId] : [id];
      const dec = await decryptSopsYaml(text, ids);
      setVault({
        entries: flattenVault(dec.data),
        lastModified: typeof dec.metadata.lastmodified === 'string' ? dec.metadata.lastmodified : undefined,
        sopsVersion: typeof dec.metadata.version === 'string' ? dec.metadata.version : undefined,
        sha,
        syncedAt: Date.now(),
        fromCache: false,
      });
      store.writeCachedVault(text);
      // Once the primary key decrypts the synced vault, automatically retire the fallback key.
      if (fbId && recipientRef.current && dec.usedRecipient === recipientRef.current) {
        await store.clearFallbackIdentity();
        setFallbackIdentity(null);
        setFallbackRecipient(null);
      }
    } catch (e) {
      setSyncError(e instanceof Error ? e.message : String(e));
    } finally {
      syncingRef.current = false;
      setSyncing(false);
    }
  }, []);

  const unlock = useCallback(async (): Promise<boolean> => {
    try {
      const hasHw = await LocalAuthentication.hasHardwareAsync();
      const enrolled = hasHw && (await LocalAuthentication.isEnrolledAsync());
      if (!enrolled) {
        setLocked(false);
        return true;
      }
      const res = await LocalAuthentication.authenticateAsync({
        promptMessage: 'Unlock sops-pass',
        cancelLabel: 'Cancel',
        disableDeviceFallback: false,
      });
      if (res.success) setLocked(false);
      return res.success;
    } catch {
      return false;
    }
  }, []);

  const lockNow = useCallback(() => setLocked(true), []);

  const wipe = useCallback(async () => {
    await store.wipeAll();
    setIdentity(null);
    setRecipient(null);
    setFallbackIdentity(null);
    setFallbackRecipient(null);
    setVault(null);
    setToken('');
    setSettings(store.DEFAULT_SETTINGS);
    setSyncError(null);
    setLocked(false);
  }, []);

  const isPostQuantum = identity ? isPqIdentity(identity) : false;

  const api = useMemo<AppApi>(
    () => ({
      ready,
      identity,
      recipient,
      isPostQuantum,
      fallbackIdentity,
      fallbackRecipient,
      settings,
      token,
      vault,
      syncing,
      syncError,
      locked,
      generateKey,
      importKey,
      migrateToPqKey,
      replaceKey,
      clearFallbackKey,
      resetKey,
      updateSettings,
      updateSyncConfig,
      updateToken,
      refresh,
      unlock,
      lockNow,
      wipe,
    }),
    [
      ready,
      identity,
      recipient,
      isPostQuantum,
      fallbackIdentity,
      fallbackRecipient,
      settings,
      token,
      vault,
      syncing,
      syncError,
      locked,
      generateKey,
      importKey,
      migrateToPqKey,
      replaceKey,
      clearFallbackKey,
      resetKey,
      updateSettings,
      updateSyncConfig,
      updateToken,
      refresh,
      unlock,
      lockNow,
      wipe,
    ],
  );

  return <Ctx.Provider value={api}>{children}</Ctx.Provider>;
}
