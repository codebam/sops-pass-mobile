import { describe, expect, it, vi } from 'vitest';

vi.mock('react-native', () => ({
  AppState: { addEventListener: () => ({ remove: () => {} }) },
  Platform: { OS: 'android' },
}));
vi.mock('expo-local-authentication', () => ({
  hasHardwareAsync: vi.fn(async () => false),
  isEnrolledAsync: vi.fn(async () => false),
  authenticateAsync: vi.fn(async () => ({ success: true })),
}));
vi.mock('expo-secure-store', () => ({
  getItemAsync: vi.fn(async () => null),
  setItemAsync: vi.fn(async () => undefined),
  deleteItemAsync: vi.fn(async () => undefined),
}));
vi.mock('expo-file-system', () => ({
  File: class MockFile {},
  Paths: { document: 'file:///mock-doc' },
}));

import { generateAgeKeyPair } from '../age';
import { GitHubConflictError } from '../github';
import { decryptSopsYaml, encryptSopsYaml, SopsFormatError, type SopsMetadata } from '../sops';
import { flattenVault, type SyncConfig, type Vault } from '../types';
import {
  DuplicateEntryError,
  executeAddEntry,
  parseEntryPathSegments,
  setVaultLeaf,
  VaultMutationError,
  type AddEntryDeps,
  type DecryptedVaultState,
} from '../../state/AppContext';

const SYNC_CFG: SyncConfig = {
  owner: 'codebam',
  repo: 'nixos',
  branch: 'master',
  path: 'secrets/passwords.enc.yaml',
};

describe('setVaultLeaf & path validation', () => {
  it('sets top-level and nested leaves, creating intermediate objects and preserving all siblings', () => {
    const original: Record<string, unknown> = {
      'google.com': 'existing-pass',
      'wordpress.com': {
        'alice@example.com': 'alice-pass',
      },
      count: 7,
    };

    const { path: p1, nextData: d1 } = setVaultLeaf(original, 'wordpress.com/bob@example.com', 'bob-pass');
    expect(p1).toBe('wordpress.com/bob@example.com');
    expect(d1).toEqual({
      'google.com': 'existing-pass',
      'wordpress.com': {
        'alice@example.com': 'alice-pass',
        'bob@example.com': 'bob-pass',
      },
      count: 7,
    });
    // Original tree must remain unmutated.
    expect((original['wordpress.com'] as Record<string, unknown>)['bob@example.com']).toBeUndefined();

    const { path: p2, nextData: d2 } = setVaultLeaf(d1, 'work/github.com/ci', 'ci-secret');
    expect(p2).toBe('work/github.com/ci');
    expect((d2.work as Record<string, Record<string, unknown>>)['github.com'].ci).toBe('ci-secret');
    expect(d2['google.com']).toBe('existing-pass');
  });

  it('rejects duplicate paths and leaf/branch collisions with DuplicateEntryError', () => {
    const tree: Record<string, unknown> = {
      'google.com': 'existing-pass',
      'wordpress.com': {
        'alice@example.com': 'alice-pass',
      },
    };

    // Exact duplicate top-level leaf
    expect(() => setVaultLeaf(tree, 'google.com', 'other')).toThrow(DuplicateEntryError);
    // Exact duplicate nested leaf
    expect(() => setVaultLeaf(tree, 'wordpress.com/alice@example.com', 'other')).toThrow(DuplicateEntryError);
    // Child under an existing leaf
    expect(() => setVaultLeaf(tree, 'google.com/subuser', 'other')).toThrow(DuplicateEntryError);
    // Leaf colliding with an existing branch object
    expect(() => setVaultLeaf(tree, 'wordpress.com', 'other')).toThrow(DuplicateEntryError);
  });

  it('rejects empty, malformed, reserved sops, and prototype-pollution paths', () => {
    for (const bad of ['', '   ', '/', '/a', 'a/', 'a//b', 'sops', 'sops/mac', '__proto__/x', 'a/constructor']) {
      expect(() => parseEntryPathSegments(bad)).toThrow(VaultMutationError);
    }
  });
});

describe('executeAddEntry fail-closed write pipeline', () => {
  async function makeDeps(overrides: Partial<AddEntryDeps> = {}): Promise<{
    deps: AddEntryDeps;
    identity: string;
    pushMock: ReturnType<typeof vi.fn>;
    writeCacheMock: ReturnType<typeof vi.fn>;
  }> {
    const kp = await generateAgeKeyPair();
    const initialData: Record<string, unknown> = {
      'google.com': 'old-google-pass',
      'github.com': { 'alice@example.com': 'old-gh-pass' },
    };
    const meta: SopsMetadata = {
      age: [{ recipient: kp.recipient, enc: '' }],
      unencrypted_suffix: '_unencrypted',
      version: '3.13.3',
    };
    const decrypted: DecryptedVaultState = {
      data: initialData,
      metadata: meta,
      macVerified: true,
    };
    const vault: Vault = {
      entries: flattenVault(initialData),
      sha: 'sha-base-100',
      syncedAt: 1700000000000,
      fromCache: false,
    };
    const pushMock = vi.fn(async () => ({
      sha: 'sha-next-200',
      commitSha: 'commit-200',
      size: 512,
      etag: '"etag-200"',
    }));
    const writeCacheMock = vi.fn();

    const deps: AddEntryDeps = {
      locked: false,
      identities: [kp.identity],
      vault,
      decrypted,
      sync: SYNC_CFG,
      token: 'ghp_test',
      encrypt: encryptSopsYaml,
      decrypt: decryptSopsYaml,
      push: pushMock as unknown as AddEntryDeps['push'],
      writeCache: writeCacheMock,
      now: () => 1700000099999,
      ...overrides,
    };
    return { deps, identity: kp.identity, pushMock, writeCacheMock };
  }

  it('refuses when locked without touching remote or cache', async () => {
    const { deps, pushMock, writeCacheMock } = await makeDeps({ locked: true });
    await expect(executeAddEntry(deps, 'new.com', 'secret-val')).rejects.toBeInstanceOf(VaultMutationError);
    expect(pushMock).not.toHaveBeenCalled();
    expect(writeCacheMock).not.toHaveBeenCalled();
  });

  it('refuses when vault is not MAC-verified or missing remote SHA', async () => {
    const { deps: unverified, pushMock: p1, writeCacheMock: c1 } = await makeDeps({
      decrypted: { data: {}, metadata: {}, macVerified: false },
    });
    await expect(executeAddEntry(unverified, 'new.com', 'secret-val')).rejects.toBeInstanceOf(VaultMutationError);
    expect(p1).not.toHaveBeenCalled();
    expect(c1).not.toHaveBeenCalled();

    const { deps: noSha, pushMock: p2, writeCacheMock: c2 } = await makeDeps();
    noSha.vault = { ...noSha.vault!, sha: '' };
    await expect(executeAddEntry(noSha, 'new.com', 'secret-val')).rejects.toBeInstanceOf(GitHubConflictError);
    expect(p2).not.toHaveBeenCalled();
    expect(c2).not.toHaveBeenCalled();
  });

  it('rejects duplicate paths without calling push or writeCache', async () => {
    const { deps, pushMock, writeCacheMock } = await makeDeps();
    await expect(executeAddEntry(deps, 'github.com/alice@example.com', 'dup-secret')).rejects.toBeInstanceOf(
      DuplicateEntryError,
    );
    expect(pushMock).not.toHaveBeenCalled();
    expect(writeCacheMock).not.toHaveBeenCalled();
  });

  it('fails closed on encrypt failure: leaves remote and cache untouched and never leaks secret', async () => {
    const secretValue = 'ULTRA_SECRET_DO_NOT_LEAK_9911';
    const { deps, pushMock, writeCacheMock } = await makeDeps({
      encrypt: vi.fn(async () => {
        throw new SopsFormatError('simulated encryption failure');
      }),
    });

    let errMsg = '';
    try {
      await executeAddEntry(deps, 'bank.com/alice', secretValue);
    } catch (e) {
      errMsg = e instanceof Error ? e.message : String(e);
    }
    expect(errMsg).toContain('Encryption failed');
    expect(errMsg).not.toContain(secretValue);
    expect(pushMock).not.toHaveBeenCalled();
    expect(writeCacheMock).not.toHaveBeenCalled();
  });

  it('fails closed on push conflict (409): leaves local cache untouched', async () => {
    const { deps, writeCacheMock } = await makeDeps({
      push: vi.fn(async () => {
        throw new GitHubConflictError('Remote vault has changed since your last sync (SHA conflict).');
      }) as unknown as AddEntryDeps['push'],
    });

    await expect(executeAddEntry(deps, 'bank.com/alice', 'pw-123')).rejects.toBeInstanceOf(GitHubConflictError);
    expect(writeCacheMock).not.toHaveBeenCalled();
  });

  it('adds password and TOTP entries, preserves siblings, pushes valid SOPS YAML, and writes encrypted cache', async () => {
    const { deps, identity, pushMock, writeCacheMock } = await makeDeps();
    const totpUri =
      'otpauth://totp/Acme:bob%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Acme&algorithm=SHA1&digits=6&period=30';

    const out = await executeAddEntry(deps, 'Acme/bob@example.com', totpUri);
    expect(out.result).toEqual({
      path: 'Acme/bob@example.com',
      sha: 'sha-next-200',
      syncedAt: 1700000099999,
    });
    expect(pushMock).toHaveBeenCalledTimes(1);
    expect(writeCacheMock).toHaveBeenCalledTimes(1);

    // Pushed ciphertext must not contain plaintext secret and must decrypt + MAC-verify cleanly.
    const pushedYaml = pushMock.mock.calls[0][2] as string;
    const pushedBaseSha = pushMock.mock.calls[0][3] as string;
    expect(pushedBaseSha).toBe('sha-base-100');
    expect(pushedYaml).not.toContain('JBSWY3DPEHPK3PXP');
    expect(pushedYaml).not.toContain('old-google-pass');

    const roundTripped = await decryptSopsYaml(pushedYaml, identity);
    expect(roundTripped.macVerified).toBe(true);
    expect(roundTripped.data).toEqual({
      'google.com': 'old-google-pass',
      'github.com': { 'alice@example.com': 'old-gh-pass' },
      Acme: { 'bob@example.com': totpUri },
    });

    // Cache received the exact encrypted text and updated metadata.
    expect(writeCacheMock.mock.calls[0][0]).toBe(pushedYaml);
    expect(writeCacheMock.mock.calls[0][1]).toMatchObject({
      sha: 'sha-next-200',
      syncedAt: 1700000099999,
      etag: '"etag-200"',
    });
    expect(out.nextVault.entries.map((e) => e.path)).toEqual([
      'Acme/bob@example.com',
      'github.com/alice@example.com',
      'google.com',
    ]);
  });
});
