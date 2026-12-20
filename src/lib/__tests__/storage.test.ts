import { beforeEach, describe, expect, it, vi } from 'vitest';

const { platformState, files, secureStoreMock } = vi.hoisted(() => ({
  platformState: { OS: 'android' as 'android' | 'ios' | 'web' },
  files: new Map<string, string>(),
  secureStoreMock: {
    getItemAsync: vi.fn<(key: string) => Promise<string | null>>(),
    setItemAsync: vi.fn<(key: string, value: string) => Promise<void>>(),
    deleteItemAsync: vi.fn<(key: string) => Promise<void>>(),
  },
}));

vi.mock('react-native', () => ({
  Platform: platformState,
}));

vi.mock('expo-secure-store', () => secureStoreMock);

vi.mock('expo-file-system', () => {
  class MockFile {
    private readonly key: string;
    constructor(dir: string, name: string) {
      this.key = `${dir}/${name}`;
    }
    get exists(): boolean {
      return files.has(this.key);
    }
    textSync(): string {
      const v = files.get(this.key);
      if (v === undefined) throw new Error(`missing file: ${this.key}`);
      return v;
    }
    write(content: string): void {
      files.set(this.key, content);
    }
    delete(): void {
      files.delete(this.key);
    }
  }
  return {
    File: MockFile,
    Paths: { document: 'file:///mock-doc' },
  };
});

import * as storage from '../storage';

describe('storage SecureStore error propagation (SPM-04)', () => {
  beforeEach(() => {
    platformState.OS = 'android';
    files.clear();
    storage.__setMemFallbackForTests(null);
    secureStoreMock.getItemAsync.mockReset();
    secureStoreMock.setItemAsync.mockReset();
    secureStoreMock.deleteItemAsync.mockReset();
  });

  it('propagates SecureStore errors on Android and never falls back to memory', async () => {
    secureStoreMock.setItemAsync.mockRejectedValue(new Error('Keystore write failed'));
    secureStoreMock.getItemAsync.mockResolvedValue(null);

    await expect(storage.saveIdentity('AGE-SECRET-KEY-1TEST')).rejects.toThrow('Keystore write failed');
    // Must not silently serve the unsaved key from memFallback.
    await expect(storage.loadIdentity()).resolves.toBeNull();

    await expect(storage.saveFallbackIdentity('AGE-SECRET-KEY-1FALLBACK')).rejects.toThrow('Keystore write failed');
    await expect(storage.loadFallbackIdentity()).resolves.toBeNull();

    await expect(storage.saveToken('ghp_secret')).rejects.toThrow('Keystore write failed');
    await expect(storage.loadToken()).resolves.toBe('');

    secureStoreMock.getItemAsync.mockRejectedValue(new Error('Keystore read failed'));
    await expect(storage.loadIdentity()).rejects.toThrow('Keystore read failed');
    await expect(storage.loadFallbackIdentity()).rejects.toThrow('Keystore read failed');
    await expect(storage.loadToken()).rejects.toThrow('Keystore read failed');
    await expect(storage.loadSettings()).rejects.toThrow('Keystore read failed');

    secureStoreMock.deleteItemAsync.mockRejectedValue(new Error('Keystore delete failed'));
    await expect(storage.clearFallbackIdentity()).rejects.toThrow('Keystore delete failed');
    await expect(storage.saveToken('')).rejects.toThrow('Keystore delete failed');
    await expect(storage.wipeAll()).rejects.toThrow('Keystore delete failed');
  });

  it('propagates SecureStore errors on iOS', async () => {
    platformState.OS = 'ios';
    secureStoreMock.setItemAsync.mockRejectedValue(new Error('Keychain error'));
    await expect(storage.saveIdentity('AGE-SECRET-KEY-1IOS')).rejects.toThrow('Keychain error');
    await expect(storage.saveSettings(storage.DEFAULT_SETTINGS)).rejects.toThrow('Keychain error');
  });

  it('uses in-memory fallback on web when SecureStore is unavailable', async () => {
    platformState.OS = 'web';
    secureStoreMock.setItemAsync.mockRejectedValue(new Error('not available on web'));
    secureStoreMock.getItemAsync.mockRejectedValue(new Error('not available on web'));
    secureStoreMock.deleteItemAsync.mockRejectedValue(new Error('not available on web'));

    await storage.saveIdentity('AGE-SECRET-KEY-1WEB');
    expect(await storage.loadIdentity()).toBe('AGE-SECRET-KEY-1WEB');

    await storage.saveToken('ghp_web');
    expect(await storage.loadToken()).toBe('ghp_web');
    await storage.saveToken('');
    expect(await storage.loadToken()).toBe('');

    await storage.saveFallbackIdentity('AGE-SECRET-KEY-1FB');
    expect(await storage.loadFallbackIdentity()).toBe('AGE-SECRET-KEY-1FB');
    await storage.clearFallbackIdentity();
    expect(await storage.loadFallbackIdentity()).toBeNull();
  });

  it('supports explicit test override for memFallback', async () => {
    platformState.OS = 'android';
    storage.__setMemFallbackForTests(true);
    secureStoreMock.setItemAsync.mockRejectedValue(new Error('unavailable'));
    secureStoreMock.getItemAsync.mockRejectedValue(new Error('unavailable'));

    await storage.saveIdentity('AGE-SECRET-KEY-1TESTMODE');
    expect(await storage.loadIdentity()).toBe('AGE-SECRET-KEY-1TESTMODE');

    platformState.OS = 'web';
    storage.__setMemFallbackForTests(false);
    await expect(storage.saveIdentity('AGE-SECRET-KEY-1STRICT')).rejects.toThrow('unavailable');
  });

  it('returns DEFAULT_SETTINGS on corrupt JSON while propagating SecureStore errors', async () => {
    secureStoreMock.getItemAsync.mockResolvedValueOnce('{not valid json');
    expect(await storage.loadSettings()).toEqual(storage.DEFAULT_SETTINGS);

    secureStoreMock.getItemAsync.mockRejectedValueOnce(new Error('Keystore locked'));
    await expect(storage.loadSettings()).rejects.toThrow('Keystore locked');
  });
});

describe('cached vault metadata & invalidation (SPM-12)', () => {
  beforeEach(() => {
    platformState.OS = 'android';
    files.clear();
    storage.__setMemFallbackForTests(null);
    secureStoreMock.getItemAsync.mockReset();
    secureStoreMock.setItemAsync.mockReset().mockResolvedValue(undefined);
    secureStoreMock.deleteItemAsync.mockReset().mockResolvedValue(undefined);
  });

  it('round-trips vault content and metadata including optional etag', () => {
    const syncKey = storage.syncConfigKey(storage.DEFAULT_SETTINGS.sync);
    const meta: storage.CachedVaultMeta = {
      sha: 'abc123',
      syncedAt: 1700000000000,
      syncKey,
      etag: '"etag-v1"',
    };

    storage.writeCachedVault('ciphertext-v1', meta);
    expect(storage.readCachedVault()).toBe('ciphertext-v1');
    expect(storage.readCachedVaultMeta()).toEqual(meta);

    // Updating metadata alone (e.g. on 304 Not Modified) keeps cached vault intact.
    const updated: storage.CachedVaultMeta = { ...meta, syncedAt: 1700000060000 };
    storage.writeCachedVaultMeta(updated);
    expect(storage.readCachedVault()).toBe('ciphertext-v1');
    expect(storage.readCachedVaultMeta()).toEqual(updated);

    storage.clearCachedVault();
    expect(storage.readCachedVault()).toBeNull();
    expect(storage.readCachedVaultMeta()).toBeNull();
  });

  it('keeps writeCachedVault(text) backward compatible and clears stale metadata', () => {
    storage.writeCachedVault('v1', {
      sha: 'oldsha',
      syncedAt: 1700000000000,
      syncKey: storage.syncConfigKey(storage.DEFAULT_SETTINGS.sync),
    });
    expect(storage.readCachedVaultMeta()).not.toBeNull();

    storage.writeCachedVault('v2');
    expect(storage.readCachedVault()).toBe('v2');
    expect(storage.readCachedVaultMeta()).toBeNull();
  });

  it('returns null for missing or malformed metadata', () => {
    expect(storage.readCachedVaultMeta()).toBeNull();

    files.set('file:///mock-doc/vault.enc.meta.json', '{bad');
    expect(storage.readCachedVaultMeta()).toBeNull();

    files.set('file:///mock-doc/vault.enc.meta.json', JSON.stringify({ sha: 'a', syncedAt: 'nope', syncKey: 'k' }));
    expect(storage.readCachedVaultMeta()).toBeNull();

    files.set('file:///mock-doc/vault.enc.meta.json', JSON.stringify({ sha: 'a', syncedAt: 123 }));
    expect(storage.readCachedVaultMeta()).toBeNull();
  });

  it('invalidates stale metadata when sync config changes, but preserves it for unrelated settings changes', async () => {
    const syncKey = storage.syncConfigKey(storage.DEFAULT_SETTINGS.sync);
    const meta: storage.CachedVaultMeta = {
      sha: 'sha-1',
      syncedAt: 1700000000000,
      syncKey,
      etag: '"e1"',
    };
    storage.writeCachedVault('cipher', meta);

    // Same sync config, different lockEnabled -> keep meta.
    await storage.saveSettings({ ...storage.DEFAULT_SETTINGS, lockEnabled: true });
    expect(storage.readCachedVaultMeta()).toEqual(meta);

    // If SecureStore fails on saveSettings, throw and keep existing meta.
    secureStoreMock.setItemAsync.mockRejectedValueOnce(new Error('disk full'));
    await expect(
      storage.saveSettings({
        ...storage.DEFAULT_SETTINGS,
        sync: { ...storage.DEFAULT_SETTINGS.sync, branch: 'develop' },
      }),
    ).rejects.toThrow('disk full');
    expect(storage.readCachedVaultMeta()).toEqual(meta);

    // Successful sync-config change -> stale meta invalidated.
    await storage.saveSettings({
      ...storage.DEFAULT_SETTINGS,
      sync: { ...storage.DEFAULT_SETTINGS.sync, branch: 'develop' },
    });
    expect(storage.readCachedVaultMeta()).toBeNull();
    // Cached ciphertext remains untouched until a new sync completes.
    expect(storage.readCachedVault()).toBe('cipher');
  });
});
