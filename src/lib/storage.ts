/**
 * Persistence: secrets (identity, token, settings) in expo-secure-store
 * (Android Keystore-backed), the encrypted vault blob cached on disk.
 * The cached blob is ciphertext — safe at rest; the plaintext never touches disk.
 *
 * A tiny in-memory fallback keeps the web preview (and explicit test overrides)
 * usable where secure storage does not exist; on native devices the
 * secure-store path is always taken and errors propagate loudly.
 */
import { Platform } from 'react-native';
import * as SecureStore from 'expo-secure-store';
import { File, Paths } from 'expo-file-system';
import type { SyncConfig } from './types';

const K_IDENTITY = 'sopspass.identity';
const K_FALLBACK_IDENTITY = 'sopspass.fallbackIdentity';
const K_TOKEN = 'sopspass.githubToken';
const K_SETTINGS = 'sopspass.settings';

export interface PersistedSettings {
  sync: SyncConfig;
  lockEnabled: boolean;
  autoClearClipboard: boolean;
}

export const DEFAULT_SETTINGS: PersistedSettings = {
  sync: { owner: 'codebam', repo: 'nixos', branch: 'master', path: 'secrets/passwords.enc.yaml' },
  lockEnabled: false,
  autoClearClipboard: true,
};

export interface CachedVaultMeta {
  sha: string;
  syncedAt: number;
  syncKey: string;
  etag?: string;
}

export function syncConfigKey(cfg: SyncConfig): string {
  return `${cfg.owner}/${cfg.repo}/${cfg.path}@${cfg.branch}`;
}

const memFallback = new Map<string, string>();
let memFallbackOverride: boolean | null = null;

function allowMemFallback(): boolean {
  return memFallbackOverride ?? Platform.OS === 'web';
}

/** @internal Test helper to override platform detection for the in-memory fallback. */
export function __setMemFallbackForTests(allow: boolean | null): void {
  memFallbackOverride = allow;
  memFallback.clear();
}

async function sGet(key: string): Promise<string | null> {
  if (!allowMemFallback()) {
    return (await SecureStore.getItemAsync(key)) ?? null;
  }
  try {
    const v = await SecureStore.getItemAsync(key);
    if (v !== null && v !== undefined) return v;
  } catch {
    /* secure store unavailable on web preview */
  }
  return memFallback.get(key) ?? null;
}

async function sSet(key: string, value: string): Promise<void> {
  if (!allowMemFallback()) {
    await SecureStore.setItemAsync(key, value);
    return;
  }
  try {
    await SecureStore.setItemAsync(key, value);
    memFallback.delete(key);
  } catch {
    memFallback.set(key, value);
  }
}

async function sDel(key: string): Promise<void> {
  if (!allowMemFallback()) {
    await SecureStore.deleteItemAsync(key);
    return;
  }
  try {
    await SecureStore.deleteItemAsync(key);
  } catch {
    /* ignore */
  }
  memFallback.delete(key);
}

export async function loadIdentity(): Promise<string | null> {
  return sGet(K_IDENTITY);
}
export async function saveIdentity(identity: string): Promise<void> {
  await sSet(K_IDENTITY, identity);
}
export async function loadFallbackIdentity(): Promise<string | null> {
  return sGet(K_FALLBACK_IDENTITY);
}
export async function saveFallbackIdentity(identity: string): Promise<void> {
  await sSet(K_FALLBACK_IDENTITY, identity);
}
export async function clearFallbackIdentity(): Promise<void> {
  await sDel(K_FALLBACK_IDENTITY);
}
export async function loadToken(): Promise<string> {
  return (await sGet(K_TOKEN)) ?? '';
}
export async function saveToken(token: string): Promise<void> {
  if (token) await sSet(K_TOKEN, token);
  else await sDel(K_TOKEN);
}

export async function loadSettings(): Promise<PersistedSettings> {
  const raw = await sGet(K_SETTINGS);
  if (!raw) return DEFAULT_SETTINGS;
  try {
    const parsed = JSON.parse(raw) as Partial<PersistedSettings>;
    return {
      ...DEFAULT_SETTINGS,
      ...parsed,
      sync: { ...DEFAULT_SETTINGS.sync, ...(parsed.sync ?? {}) },
    };
  } catch {
    return DEFAULT_SETTINGS;
  }
}
export async function saveSettings(s: PersistedSettings): Promise<void> {
  await sSet(K_SETTINGS, JSON.stringify(s));
  const meta = readCachedVaultMeta();
  if (meta && meta.syncKey !== syncConfigKey(s.sync)) {
    clearCachedVaultMeta();
  }
}

// --- cached encrypted vault ------------------------------------------------

function vaultCacheFile(): File {
  return new File(Paths.document, 'vault.enc.yaml');
}

function vaultCacheMetaFile(): File {
  return new File(Paths.document, 'vault.enc.meta.json');
}

export function readCachedVault(): string | null {
  try {
    const f = vaultCacheFile();
    if (!f.exists) return null;
    return f.textSync();
  } catch {
    return null;
  }
}

export function readCachedVaultMeta(): CachedVaultMeta | null {
  try {
    const f = vaultCacheMetaFile();
    if (!f.exists) return null;
    const raw = f.textSync();
    const parsed = JSON.parse(raw) as Partial<CachedVaultMeta>;
    if (
      !parsed ||
      typeof parsed !== 'object' ||
      typeof parsed.sha !== 'string' ||
      typeof parsed.syncedAt !== 'number' ||
      !Number.isFinite(parsed.syncedAt) ||
      typeof parsed.syncKey !== 'string'
    ) {
      return null;
    }
    const meta: CachedVaultMeta = {
      sha: parsed.sha,
      syncedAt: parsed.syncedAt,
      syncKey: parsed.syncKey,
    };
    if (typeof parsed.etag === 'string' && parsed.etag !== '') meta.etag = parsed.etag;
    return meta;
  } catch {
    return null;
  }
}

export function writeCachedVaultMeta(meta: CachedVaultMeta): void {
  try {
    vaultCacheMetaFile().write(JSON.stringify(meta));
  } catch {
    /* cache metadata is best-effort */
  }
}

export function clearCachedVaultMeta(): void {
  try {
    const f = vaultCacheMetaFile();
    if (f.exists) f.delete();
  } catch {
    /* ignore */
  }
}

export function writeCachedVault(text: string, meta?: CachedVaultMeta): void {
  try {
    vaultCacheFile().write(text);
    if (meta) writeCachedVaultMeta(meta);
    else clearCachedVaultMeta();
  } catch {
    /* cache is best-effort */
  }
}

export function clearCachedVault(): void {
  try {
    const f = vaultCacheFile();
    if (f.exists) f.delete();
  } catch {
    /* ignore */
  }
  clearCachedVaultMeta();
}

/** Forget everything: identity, token, settings, cached vault. */
export async function wipeAll(): Promise<void> {
  await sDel(K_IDENTITY);
  await sDel(K_FALLBACK_IDENTITY);
  await sDel(K_TOKEN);
  await sDel(K_SETTINGS);
  clearCachedVault();
}
