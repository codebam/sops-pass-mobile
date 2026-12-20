import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { AppState } from 'react-native';
import * as LocalAuthentication from 'expo-local-authentication';
import { generateAgeKeyPair, isPqIdentity, recipientForIdentity, type AgeKeyPair } from '../lib/age';
import {
  decryptSopsYaml,
  encryptSopsYaml,
  SopsError,
  type DecryptedSops,
  type SopsMetadata,
} from '../lib/sops';
import { fetchVaultFromGitHub, GitHubConflictError, pushVaultToGitHub } from '../lib/github';
import { flattenVault, type AddEntryResult, type Vault, type SyncConfig } from '../lib/types';
import * as store from '../lib/storage';
import type { PersistedSettings } from '../lib/storage';

export type { AddEntryResult, Vault } from '../lib/types';

export class DuplicateEntryError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DuplicateEntryError';
  }
}

export class VaultMutationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'VaultMutationError';
  }
}

export interface DecryptedVaultState {
  data: Record<string, unknown>;
  metadata: SopsMetadata;
  macVerified: boolean;
}

const FORBIDDEN_PATH_SEGMENTS = new Set(['__proto__', 'constructor', 'prototype']);

/** Parse and validate a pass-style vault entry path into non-empty key segments. */
export function parseEntryPathSegments(rawPath: string): string[] {
  const trimmed = rawPath.trim();
  if (!trimmed) {
    throw new VaultMutationError('Entry path is required.');
  }
  const segments = trimmed.split('/');
  if (segments.some((s) => s.trim().length === 0)) {
    throw new VaultMutationError('Entry path cannot start or end with "/" or contain empty segments.');
  }
  const clean = segments.map((s) => s.trim());
  if (clean[0] === 'sops') {
    throw new VaultMutationError('Entry path cannot use the reserved top-level name "sops".');
  }
  for (const seg of clean) {
    if (FORBIDDEN_PATH_SEGMENTS.has(seg)) {
      throw new VaultMutationError(`Entry path contains a reserved segment "${seg}".`);
    }
  }
  return clean;
}

function isPlainRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v) && !(v instanceof Uint8Array);
}

/**
 * Return a copy of `tree` with a new leaf inserted at `rawPath`, creating intermediate
 * objects as needed while preserving all existing siblings and non-target branches.
 * Rejects duplicate paths and leaf/branch collisions with `DuplicateEntryError`.
 */
export function setVaultLeaf(
  tree: Record<string, unknown>,
  rawPath: string,
  value: string,
): { path: string; nextData: Record<string, unknown> } {
  const segments = parseEntryPathSegments(rawPath);
  const normalizedPath = segments.join('/');

  const insertAt = (node: Record<string, unknown>, depth: number): Record<string, unknown> => {
    const seg = segments[depth];
    const hasOwn = Object.prototype.hasOwnProperty.call(node, seg);

    if (depth === segments.length - 1) {
      if (hasOwn) {
        throw new DuplicateEntryError(`Entry "${normalizedPath}" already exists.`);
      }
      return { ...node, [seg]: value };
    }

    if (!hasOwn) {
      return { ...node, [seg]: insertAt({}, depth + 1) };
    }

    const existing = node[seg];
    if (!isPlainRecord(existing)) {
      const prefix = segments.slice(0, depth + 1).join('/');
      throw new DuplicateEntryError(
        `Cannot add "${normalizedPath}" because "${prefix}" already exists as an entry.`,
      );
    }

    return { ...node, [seg]: insertAt(existing, depth + 1) };
  };

  return { path: normalizedPath, nextData: insertAt(tree, 0) };
}

export interface AddEntryDeps {
  locked: boolean;
  identities: string[];
  vault: Vault | null;
  decrypted: DecryptedVaultState | null;
  sync: SyncConfig;
  token: string;
  encrypt: typeof encryptSopsYaml;
  decrypt: typeof decryptSopsYaml;
  push: typeof pushVaultToGitHub;
  writeCache: (encryptedText: string, meta: store.CachedVaultMeta) => void;
  now?: () => number;
}

export interface AddEntryExecutionResult {
  result: AddEntryResult;
  nextVault: Vault;
  nextDecrypted: DecryptedVaultState;
  encryptedText: string;
}

/**
 * Fail-closed vault mutation pipeline:
 * 1. Require unlocked state, MAC-verified decrypted tree, and a known remote blob SHA.
 * 2. Insert leaf without overwriting duplicates or mutating existing state.
 * 3. Re-encrypt to existing age recipients and self-verify decrypt + MAC before upload.
 * 4. Push to GitHub with exact blob SHA (aborting on SHA conflict without touching cache).
 * 5. Write encrypted cache and return updated state only after remote push succeeds.
 */
export async function executeAddEntry(
  deps: AddEntryDeps,
  rawPath: string,
  value: string,
): Promise<AddEntryExecutionResult> {
  if (deps.locked) {
    throw new VaultMutationError('Vault is locked. Unlock before adding entries.');
  }
  if (deps.identities.length === 0) {
    throw new VaultMutationError('No device key configured.');
  }
  if (!deps.vault || !deps.decrypted || deps.decrypted.macVerified !== true) {
    throw new VaultMutationError('No verified vault is loaded. Sync with GitHub before adding entries.');
  }
  if (!deps.vault.sha || deps.vault.sha.trim().length === 0) {
    throw new GitHubConflictError(
      'Cannot save without a synced vault revision (SHA). Sync with GitHub first and try again.',
    );
  }
  if (typeof value !== 'string' || value.length === 0) {
    throw new VaultMutationError('Entry value cannot be empty.');
  }

  const { path, nextData } = setVaultLeaf(deps.decrypted.data, rawPath, value);

  let encryptedText: string;
  try {
    encryptedText = await deps.encrypt(nextData, deps.decrypted.metadata);
  } catch (e) {
    if (e instanceof SopsError) {
      throw new VaultMutationError(`Encryption failed: ${e.message}`);
    }
    throw new VaultMutationError('Failed to encrypt updated vault.');
  }

  let verified: DecryptedSops;
  try {
    verified = await deps.decrypt(encryptedText, deps.identities);
  } catch {
    throw new VaultMutationError('Encrypted vault failed integrity verification before upload.');
  }
  if (verified.macVerified !== true) {
    throw new VaultMutationError('Encrypted vault failed MAC verification before upload.');
  }

  const pushRes = await deps.push(deps.sync, deps.token, encryptedText, deps.vault.sha);

  const syncedAt = (deps.now ?? Date.now)();
  deps.writeCache(encryptedText, {
    sha: pushRes.sha,
    syncedAt,
    syncKey: store.syncConfigKey(deps.sync),
    etag: pushRes.etag,
  });

  const nextVault: Vault = {
    entries: flattenVault(nextData),
    lastModified: typeof verified.metadata.lastmodified === 'string' ? verified.metadata.lastmodified : undefined,
    sopsVersion: typeof verified.metadata.version === 'string' ? verified.metadata.version : undefined,
    sha: pushRes.sha,
    syncedAt,
    fromCache: false,
  };

  const nextDecrypted: DecryptedVaultState = {
    data: nextData,
    metadata: verified.metadata,
    macVerified: true,
  };

  return {
    result: { path, sha: pushRes.sha, syncedAt },
    nextVault,
    nextDecrypted,
    encryptedText,
  };
}

export type CacheDecryptor = 'primary' | 'fallback' | 'none' | 'no-cache';

export interface FallbackDecision {
  action: 'keep' | 'set' | 'clear';
  nextFallback: string | null;
}

export interface KeyChangeStore {
  saveIdentity(identity: string): Promise<void>;
  saveFallbackIdentity(identity: string): Promise<void>;
  clearFallbackIdentity(): Promise<void>;
}

export interface KeyChangeOptions {
  /** Explicitly allow replacing an existing fallback identity when cache verification cannot prove the previous key decrypts the vault. */
  forceOverwriteFallback?: boolean;
}

/**
 * Decide how to update `fallbackIdentity` when rotating/replacing `prevId` -> `newId`.
 * Never silently discards an existing fallback identity that may be the only key able
 * to decrypt the vault before `sops updatekeys` + sync completes.
 */
export function decideFallbackIdentity(
  prevId: string | null,
  existingFbId: string | null,
  newId: string,
  cacheDecryptor: CacheDecryptor,
  forceOverwriteFallback = false,
): FallbackDecision {
  if (!prevId || prevId === newId) {
    return { action: 'keep', nextFallback: existingFbId };
  }
  if (!existingFbId) {
    return { action: 'set', nextFallback: prevId };
  }
  if (existingFbId === newId) {
    // User is restoring the fallback key back to primary.
    if (cacheDecryptor === 'primary') {
      return { action: 'set', nextFallback: prevId };
    }
    return { action: 'clear', nextFallback: null };
  }
  if (existingFbId === prevId) {
    return { action: 'keep', nextFallback: existingFbId };
  }
  if (cacheDecryptor === 'primary') {
    // Verified that the current primary decrypts the cached vault; safe to replace stale fallback.
    return { action: 'set', nextFallback: prevId };
  }
  if (cacheDecryptor === 'fallback') {
    // Existing fallback is verified as the key that decrypts the cached vault — retain it.
    return { action: 'keep', nextFallback: existingFbId };
  }
  if (forceOverwriteFallback) {
    return { action: 'set', nextFallback: prevId };
  }
  throw new Error(
    'A fallback key is already stored and cannot be verified against a cached vault. ' +
      'Enroll the current key and sync, or remove the fallback key before rotating again.',
  );
}

/**
 * Persist fallback and primary identities consistently, rolling back the fallback
 * mutation if writing the primary identity fails.
 */
export async function persistKeyChange(
  deps: KeyChangeStore,
  nextId: string,
  nextFbId: string | null,
  prevFbId: string | null,
): Promise<void> {
  const fbChanged = nextFbId !== prevFbId;
  if (fbChanged) {
    if (nextFbId) {
      await deps.saveFallbackIdentity(nextFbId);
    } else {
      await deps.clearFallbackIdentity();
    }
  }
  try {
    await deps.saveIdentity(nextId);
  } catch (err) {
    if (fbChanged) {
      if (prevFbId) {
        await deps.saveFallbackIdentity(prevFbId).catch(() => {});
      } else {
        await deps.clearFallbackIdentity().catch(() => {});
      }
    }
    throw err;
  }
}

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
  saving: boolean;
  syncError: string | null;
  locked: boolean;

  generateKey(): Promise<AgeKeyPair>;
  importKey(identity: string): Promise<string>;
  migrateToPqKey(opts?: KeyChangeOptions): Promise<AgeKeyPair>;
  replaceKey(identity: string, opts?: KeyChangeOptions): Promise<string>;
  clearFallbackKey(): Promise<void>;
  updateSettings(patch: Partial<PersistedSettings>): Promise<void>;
  updateSyncConfig(sync: Partial<SyncConfig>): Promise<void>;
  updateToken(token: string): Promise<void>;
  refresh(): Promise<void>;
  addEntry(path: string, value: string): Promise<AddEntryResult>;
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
  const [saving, setSaving] = useState(false);
  const [syncError, setSyncError] = useState<string | null>(null);
  const [locked, setLocked] = useState(false);

  const mountedRef = useRef(true);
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
  const vaultRef = useRef<Vault | null>(vault);
  vaultRef.current = vault;
  const decryptedStateRef = useRef<DecryptedVaultState | null>(null);
  const lockedRef = useRef(locked);
  lockedRef.current = locked;
  const syncingRef = useRef(false);
  const writingRef = useRef(false);
  const vaultGenRef = useRef(0);
  const nextRefreshIdRef = useRef(0);
  const activeRefreshIdRef = useRef(0);
  const unlockInFlightRef = useRef<Promise<boolean> | null>(null);

  const applyVault = useCallback((next: Vault | null) => {
    vaultRef.current = next;
    if (next === null) decryptedStateRef.current = null;
    if (mountedRef.current) setVault(next);
  }, []);

  const decryptCachedVault = useCallback(
    async (id: string, fbId: string | null, primaryRec: string | null, gen: number) => {
      const isStale = () =>
        !mountedRef.current || gen !== vaultGenRef.current || lockedRef.current || identityRef.current !== id;
      if (isStale()) return;

      const cached = store.readCachedVault();
      if (!cached) return;

      try {
        const ids = fbId ? [id, fbId] : [id];
        const dec = await decryptSopsYaml(cached, ids);
        if (isStale()) return;
        // SPM-01 caller defense: refuse to expose unverified plaintext.
        if (dec.macVerified !== true) return;

        const cachedMeta = store.readCachedVaultMeta();
        const metaMatches = cachedMeta && cachedMeta.syncKey === store.syncConfigKey(settingsRef.current.sync);

        decryptedStateRef.current = {
          data: dec.data,
          metadata: dec.metadata,
          macVerified: true,
        };
        applyVault({
          entries: flattenVault(dec.data),
          lastModified: typeof dec.metadata.lastmodified === 'string' ? dec.metadata.lastmodified : undefined,
          sopsVersion: typeof dec.metadata.version === 'string' ? dec.metadata.version : undefined,
          sha: metaMatches ? cachedMeta.sha : '',
          // SPM-12: do not fabricate a cache freshness timestamp when storage lacks metadata.
          syncedAt: metaMatches ? cachedMeta.syncedAt : 0,
          fromCache: true,
        });
        if (fbId && primaryRec && dec.usedRecipient === primaryRec) {
          if (isStale()) return;
          await store.clearFallbackIdentity();
          if (isStale()) return;
          fallbackIdentityRef.current = null;
          setFallbackIdentity(null);
          setFallbackRecipient(null);
        }
      } catch {
        /* corrupt/rotated cache — a network refresh will fix it */
      }
    },
    [applyVault],
  );

  const inspectCacheDecryptor = useCallback(
    async (prevId: string | null, prevFbId: string | null): Promise<CacheDecryptor> => {
      // Fail closed: never decrypt cached ciphertext while locked.
      if (lockedRef.current) return 'no-cache';
      const cached = store.readCachedVault();
      if (!cached) return 'no-cache';
      if (prevId) {
        try {
          const dec = await decryptSopsYaml(cached, [prevId]);
          if (dec.macVerified === true) return 'primary';
        } catch {
          /* continue to check fallback identity independently */
        }
      }
      if (prevFbId) {
        try {
          const dec = await decryptSopsYaml(cached, [prevFbId]);
          if (dec.macVerified === true) return 'fallback';
        } catch {
          /* neither key decrypts the cached vault */
        }
      }
      return 'none';
    },
    [],
  );

  // --- boot -----------------------------------------------------------------
  useEffect(() => {
    mountedRef.current = true;
    const bootGen = vaultGenRef.current;
    (async () => {
      try {
        const [id, fbId, tok, s] = await Promise.all([
          store.loadIdentity(),
          store.loadFallbackIdentity(),
          store.loadToken(),
          store.loadSettings(),
        ]);
        if (!mountedRef.current || bootGen !== vaultGenRef.current) return;

        identityRef.current = id;
        fallbackIdentityRef.current = fbId;
        tokenRef.current = tok;
        settingsRef.current = s;
        setIdentity(id);
        setFallbackIdentity(fbId);
        setToken(tok);
        setSettings(s);

        if (fbId) {
          let fbRec: string | null = null;
          try {
            fbRec = await recipientForIdentity(fbId);
          } catch {
            fbRec = null;
          }
          if (!mountedRef.current || bootGen !== vaultGenRef.current) return;
          setFallbackRecipient(fbRec);
        }

        if (id) {
          let primaryRec: string | null = null;
          try {
            primaryRec = await recipientForIdentity(id);
          } catch {
            primaryRec = null;
          }
          if (!mountedRef.current || bootGen !== vaultGenRef.current) return;
          recipientRef.current = primaryRec;
          setRecipient(primaryRec);

          const shouldLock = s.lockEnabled;
          lockedRef.current = shouldLock;
          setLocked(shouldLock);

          // SPM-02: defer cached vault decryption until unlocked.
          if (!shouldLock) {
            await decryptCachedVault(id, fbId, primaryRec, bootGen);
          }
        } else {
          lockedRef.current = false;
          setLocked(false);
        }
      } catch {
        /* ignore boot failure and allow UI to proceed */
      } finally {
        if (mountedRef.current) setReady(true);
      }
    })();
    return () => {
      mountedRef.current = false;
    };
  }, [decryptCachedVault]);

  const lockNow = useCallback(() => {
    if (!identityRef.current) return;
    vaultGenRef.current += 1;
    activeRefreshIdRef.current = 0;
    syncingRef.current = false;
    lockedRef.current = true;
    applyVault(null);
    if (mountedRef.current) {
      setSyncing(false);
      setLocked(true);
    }
  }, [applyVault]);

  // --- lock on background ---------------------------------------------------
  useEffect(() => {
    const sub = AppState.addEventListener('change', (state) => {
      if (state === 'background' && settingsRef.current.lockEnabled && identityRef.current) {
        lockNow();
      }
    });
    return () => sub.remove();
  }, [lockNow]);

  // --- actions --------------------------------------------------------------
  const generateKey = useCallback(async (): Promise<AgeKeyPair> => {
    const kp = await generateAgeKeyPair();
    await store.saveIdentity(kp.identity);
    vaultGenRef.current += 1;
    activeRefreshIdRef.current = 0;
    syncingRef.current = false;
    identityRef.current = kp.identity;
    recipientRef.current = kp.recipient;
    setSyncing(false);
    setIdentity(kp.identity);
    setRecipient(kp.recipient);
    return kp;
  }, []);

  const importKey = useCallback(async (raw: string): Promise<string> => {
    const trimmed = raw.trim();
    const rec = await recipientForIdentity(trimmed); // throws when malformed
    await store.saveIdentity(trimmed);
    vaultGenRef.current += 1;
    activeRefreshIdRef.current = 0;
    syncingRef.current = false;
    identityRef.current = trimmed;
    recipientRef.current = rec;
    setSyncing(false);
    setIdentity(trimmed);
    setRecipient(rec);
    return rec;
  }, []);

  const rotateToIdentity = useCallback(
    async (nextId: string, nextRec: string, opts?: KeyChangeOptions) => {
      const startGen = vaultGenRef.current;
      const prevId = identityRef.current;
      const prevRec = recipientRef.current;
      const prevFbId = fallbackIdentityRef.current;

      const needCacheCheck = Boolean(prevFbId && prevId && prevId !== nextId);
      const cacheDecryptor: CacheDecryptor = needCacheCheck
        ? await inspectCacheDecryptor(prevId, prevFbId)
        : 'no-cache';

      if (vaultGenRef.current !== startGen) {
        throw new Error('Key change aborted because vault state changed.');
      }

      const decision = decideFallbackIdentity(
        prevId,
        prevFbId,
        nextId,
        cacheDecryptor,
        opts?.forceOverwriteFallback,
      );

      await persistKeyChange(
        {
          saveIdentity: store.saveIdentity,
          saveFallbackIdentity: store.saveFallbackIdentity,
          clearFallbackIdentity: store.clearFallbackIdentity,
        },
        nextId,
        decision.nextFallback,
        prevFbId,
      );

      vaultGenRef.current += 1;
      activeRefreshIdRef.current = 0;
      syncingRef.current = false;
      if (mountedRef.current) setSyncing(false);

      if (decision.nextFallback !== prevFbId) {
        fallbackIdentityRef.current = decision.nextFallback;
        if (mountedRef.current) setFallbackIdentity(decision.nextFallback);
        if (decision.nextFallback) {
          const nextFbRec =
            decision.nextFallback === prevId
              ? (prevRec ?? (await recipientForIdentity(prevId).catch(() => null)))
              : await recipientForIdentity(decision.nextFallback).catch(() => null);
          if (mountedRef.current) setFallbackRecipient(nextFbRec);
        } else if (mountedRef.current) {
          setFallbackRecipient(null);
        }
      }

      identityRef.current = nextId;
      recipientRef.current = nextRec;
      if (mountedRef.current) {
        setIdentity(nextId);
        setRecipient(nextRec);
      }
    },
    [inspectCacheDecryptor],
  );

  /**
   * Generate a fresh post-quantum ML-KEM-768+X25519 key without wiping app data.
   * Keeps the working identity as a fallback so the vault stays readable until
   * the new `age1pq1...` recipient is added to `.sops.yaml` and synced.
   */
  const migrateToPqKey = useCallback(
    async (opts?: KeyChangeOptions): Promise<AgeKeyPair> => {
      const kp = await generateAgeKeyPair();
      await rotateToIdentity(kp.identity, kp.recipient, opts);
      return kp;
    },
    [rotateToIdentity],
  );

  /**
   * Replace the active key with an imported identity without wiping token/settings.
   * Preserves the working identity as a fallback until the new key decrypts the vault.
   */
  const replaceKey = useCallback(
    async (raw: string, opts?: KeyChangeOptions): Promise<string> => {
      const trimmed = raw.trim();
      const rec = await recipientForIdentity(trimmed); // throws when malformed
      await rotateToIdentity(trimmed, rec, opts);
      return rec;
    },
    [rotateToIdentity],
  );

  const clearFallbackKey = useCallback(async () => {
    await store.clearFallbackIdentity();
    vaultGenRef.current += 1;
    fallbackIdentityRef.current = null;
    if (mountedRef.current) {
      setFallbackIdentity(null);
      setFallbackRecipient(null);
    }
  }, []);

  const updateSettings = useCallback(async (patch: Partial<PersistedSettings>) => {
    const next = { ...settingsRef.current, ...patch, sync: { ...settingsRef.current.sync, ...(patch.sync ?? {}) } };
    await store.saveSettings(next);
    settingsRef.current = next;
    if (mountedRef.current) setSettings(next);
  }, []);

  const updateSyncConfig = useCallback(
    async (sync: Partial<SyncConfig>) => updateSettings({ sync: { ...settingsRef.current.sync, ...sync } as SyncConfig }),
    [updateSettings],
  );

  const updateToken = useCallback(async (t: string) => {
    await store.saveToken(t);
    tokenRef.current = t;
    if (mountedRef.current) setToken(t);
  }, []);

  const refresh = useCallback(async () => {
    const id = identityRef.current;
    if (!id || lockedRef.current || syncingRef.current || writingRef.current) return;
    const gen = vaultGenRef.current;
    const myRefreshId = ++nextRefreshIdRef.current;
    activeRefreshIdRef.current = myRefreshId;
    syncingRef.current = true;
    setSyncing(true);
    setSyncError(null);

    const isStale = () =>
      !mountedRef.current || gen !== vaultGenRef.current || lockedRef.current || identityRef.current !== id;

    try {
      const { text, sha, etag } = await fetchVaultFromGitHub(settingsRef.current.sync, tokenRef.current);
      if (isStale()) return;

      const fbId = fallbackIdentityRef.current;
      const ids = fbId ? [id, fbId] : [id];
      const dec = await decryptSopsYaml(text, ids);
      if (isStale()) return;

      // SPM-01 caller defense: require verified MAC before exposing or caching decrypted data.
      if (dec.macVerified !== true) {
        throw new Error('SOPS integrity check failed: missing or unverified MAC');
      }

      const syncedAt = Date.now();
      decryptedStateRef.current = {
        data: dec.data,
        metadata: dec.metadata,
        macVerified: true,
      };
      applyVault({
        entries: flattenVault(dec.data),
        lastModified: typeof dec.metadata.lastmodified === 'string' ? dec.metadata.lastmodified : undefined,
        sopsVersion: typeof dec.metadata.version === 'string' ? dec.metadata.version : undefined,
        sha,
        syncedAt,
        fromCache: false,
      });
      store.writeCachedVault(text, {
        sha,
        syncedAt,
        syncKey: store.syncConfigKey(settingsRef.current.sync),
        etag,
      });

      // Once the primary key decrypts the synced vault, automatically retire the fallback key.
      if (fbId && recipientRef.current && dec.usedRecipient === recipientRef.current) {
        if (isStale()) return;
        await store.clearFallbackIdentity();
        if (isStale()) return;
        fallbackIdentityRef.current = null;
        setFallbackIdentity(null);
        setFallbackRecipient(null);
      }
    } catch (e) {
      if (!isStale()) {
        setSyncError(e instanceof Error ? e.message : String(e));
      }
    } finally {
      if (activeRefreshIdRef.current === myRefreshId) {
        activeRefreshIdRef.current = 0;
        syncingRef.current = false;
        if (mountedRef.current) setSyncing(false);
      }
    }
  }, [applyVault]);

  const addEntry = useCallback(
    async (rawPath: string, value: string): Promise<AddEntryResult> => {
      if (lockedRef.current) {
        throw new VaultMutationError('Vault is locked. Unlock before adding entries.');
      }
      if (syncingRef.current || writingRef.current) {
        throw new VaultMutationError('Sync or save already in progress. Please wait and try again.');
      }

      const id = identityRef.current;
      const fbId = fallbackIdentityRef.current;
      const ids = id ? (fbId ? [id, fbId] : [id]) : [];
      const gen = vaultGenRef.current;
      const isStale = () =>
        !mountedRef.current || gen !== vaultGenRef.current || lockedRef.current || identityRef.current !== id;

      writingRef.current = true;
      if (mountedRef.current) setSaving(true);
      try {
        const execResult = await executeAddEntry(
          {
            locked: lockedRef.current,
            identities: ids,
            vault: vaultRef.current,
            decrypted: decryptedStateRef.current,
            sync: settingsRef.current.sync,
            token: tokenRef.current,
            encrypt: encryptSopsYaml,
            decrypt: decryptSopsYaml,
            push: pushVaultToGitHub,
            writeCache: (encryptedText, meta) => {
              store.writeCachedVault(encryptedText, meta);
            },
          },
          rawPath,
          value,
        );
        if (!isStale()) {
          decryptedStateRef.current = execResult.nextDecrypted;
          applyVault(execResult.nextVault);
          setSyncError(null);
        }
        return execResult.result;
      } finally {
        writingRef.current = false;
        if (mountedRef.current) setSaving(false);
      }
    },
    [applyVault],
  );

  const unlock = useCallback((): Promise<boolean> => {
    if (unlockInFlightRef.current) return unlockInFlightRef.current;
    const promise = (async () => {
      try {
        const hasHw = await LocalAuthentication.hasHardwareAsync();
        const enrolled = hasHw && (await LocalAuthentication.isEnrolledAsync());
        let ok = false;
        if (!enrolled) {
          ok = true;
        } else {
          const res = await LocalAuthentication.authenticateAsync({
            promptMessage: 'Unlock sops-pass',
            cancelLabel: 'Cancel',
            disableDeviceFallback: false,
          });
          ok = res.success;
        }
        if (ok) {
          lockedRef.current = false;
          if (mountedRef.current) setLocked(false);
          const id = identityRef.current;
          if (id && !vaultRef.current) {
            await decryptCachedVault(id, fallbackIdentityRef.current, recipientRef.current, vaultGenRef.current);
          }
        }
        return ok;
      } catch {
        return false;
      } finally {
        unlockInFlightRef.current = null;
      }
    })();
    unlockInFlightRef.current = promise;
    return promise;
  }, [decryptCachedVault]);

  const wipe = useCallback(async () => {
    // Bump generation immediately so any in-flight refresh or cache decrypt cannot resurrect wiped data.
    vaultGenRef.current += 1;
    activeRefreshIdRef.current = 0;
    syncingRef.current = false;
    lockedRef.current = false;
    identityRef.current = null;
    recipientRef.current = null;
    fallbackIdentityRef.current = null;
    tokenRef.current = '';
    settingsRef.current = store.DEFAULT_SETTINGS;

    applyVault(null);
    if (mountedRef.current) {
      setSyncing(false);
      setSyncError(null);
      setIdentity(null);
      setRecipient(null);
      setFallbackIdentity(null);
      setFallbackRecipient(null);
      setToken('');
      setSettings(store.DEFAULT_SETTINGS);
      setLocked(false);
    }

    await store.wipeAll();
  }, [applyVault]);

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
      saving,
      syncError,
      locked,
      generateKey,
      importKey,
      migrateToPqKey,
      replaceKey,
      clearFallbackKey,
      updateSettings,
      updateSyncConfig,
      updateToken,
      refresh,
      addEntry,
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
      saving,
      syncError,
      locked,
      generateKey,
      importKey,
      migrateToPqKey,
      replaceKey,
      clearFallbackKey,
      updateSettings,
      updateSyncConfig,
      updateToken,
      refresh,
      addEntry,
      unlock,
      lockNow,
      wipe,
    ],
  );

  return <Ctx.Provider value={api}>{children}</Ctx.Provider>;
}
