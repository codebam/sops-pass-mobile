import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { base64 } from '@scure/base';
import {
  DEFAULT_FETCH_TIMEOUT_MS,
  GitHubConflictError,
  pushVaultToGitHub,
} from '../github';
import type { SyncConfig } from '../types';
import { utf8Decode } from '../utf8';

const CFG: SyncConfig = {
  owner: 'codebam',
  repo: 'nixos',
  branch: 'master',
  path: 'secrets/passwords.enc.yaml',
};

describe('pushVaultToGitHub', () => {
  const fetchMock = vi.fn<typeof fetch>();

  beforeEach(() => {
    fetchMock.mockReset();
    vi.stubGlobal('fetch', fetchMock);
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it('sends PUT with base64 UTF-8 content, branch, and exact sha without relying on TextEncoder', async () => {
    const encryptedYaml = 'entry: ENC[AES256_GCM,data:abc,iv:def,tag:ghi,type:str]\n# café 🔐\n';
    const textEncoderSpy = vi.fn(function (this: unknown) {
      throw new Error('global TextEncoder must not be used');
    });
    const prevTextEncoder = globalThis.TextEncoder;

    fetchMock.mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          content: { sha: 'new-blob-sha-222', size: 128 },
          commit: { sha: 'new-commit-sha-999' },
        }),
        { status: 200, headers: { etag: '"etag-new"' } },
      ),
    );

    let res: Awaited<ReturnType<typeof pushVaultToGitHub>>;
    vi.stubGlobal('TextEncoder', textEncoderSpy);
    try {
      res = await pushVaultToGitHub(CFG, 'ghp_write_tok', encryptedYaml, 'old-blob-sha-111');
    } finally {
      vi.stubGlobal('TextEncoder', prevTextEncoder);
    }

    expect(textEncoderSpy).not.toHaveBeenCalled();
    expect(res).toEqual({
      sha: 'new-blob-sha-222',
      commitSha: 'new-commit-sha-999',
      size: 128,
      etag: '"etag-new"',
    });

    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe('https://api.github.com/repos/codebam/nixos/contents/secrets/passwords.enc.yaml');
    expect(init?.method).toBe('PUT');
    const headers = init?.headers as Record<string, string>;
    expect(headers.Authorization).toBe('Bearer ghp_write_tok');
    expect(headers['Content-Type']).toBe('application/json');

    const sentBody = JSON.parse(String(init?.body)) as {
      message: string;
      content: string;
      sha: string;
      branch: string;
    };
    expect(sentBody.sha).toBe('old-blob-sha-111');
    expect(sentBody.branch).toBe('master');
    expect(sentBody.message).toBe('sops-pass: update vault');
    expect(utf8Decode(base64.decode(sentBody.content))).toBe(encryptedYaml);
  });

  it('aborts with GitHubConflictError on HTTP 409 SHA mismatch (never force-overwrites)', async () => {
    fetchMock.mockResolvedValueOnce(
      new Response(
        JSON.stringify({ message: 'secrets/passwords.enc.yaml does not match old-sha' }),
        { status: 409 },
      ),
    );

    await expect(pushVaultToGitHub(CFG, 'ghp_tok', 'yaml', 'old-sha')).rejects.toBeInstanceOf(
      GitHubConflictError,
    );
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('aborts with GitHubConflictError on HTTP 422 SHA validation mismatch', async () => {
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ message: 'Invalid request. "sha" was not supplied.' }), { status: 422 }),
    );

    await expect(pushVaultToGitHub(CFG, 'ghp_tok', 'yaml', 'stale-sha')).rejects.toBeInstanceOf(
      GitHubConflictError,
    );
  });

  it('refuses locally without calling fetch when sha or token is empty', async () => {
    await expect(pushVaultToGitHub(CFG, 'ghp_tok', 'yaml', '')).rejects.toBeInstanceOf(GitHubConflictError);
    await expect(pushVaultToGitHub(CFG, 'ghp_tok', 'yaml', '   ')).rejects.toBeInstanceOf(GitHubConflictError);
    await expect(pushVaultToGitHub(CFG, '', 'yaml', 'valid-sha')).rejects.toThrow(/token required/i);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('surfaces clear errors for 401, 403 permission denied, 429 rate limit, 404, timeout, and missing sha in response', async () => {
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ message: 'Bad credentials' }), { status: 401 }),
    );
    await expect(pushVaultToGitHub(CFG, 'tok', 'yaml', 'sha1')).rejects.toThrow(/GitHub 401/);

    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ message: 'Resource not accessible by personal access token' }), {
        status: 403,
      }),
    );
    await expect(pushVaultToGitHub(CFG, 'tok', 'yaml', 'sha1')).rejects.toThrow(/Contents: Read and write/);

    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ message: 'Too many requests' }), {
        status: 429,
        headers: { 'retry-after': '15' },
      }),
    );
    await expect(pushVaultToGitHub(CFG, 'tok', 'yaml', 'sha1')).rejects.toThrow(/GitHub 429 rate limited.*15s/);

    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ message: 'Not Found' }), { status: 404 }),
    );
    await expect(pushVaultToGitHub(CFG, 'tok', 'yaml', 'sha1')).rejects.toThrow(/GitHub 404/);

    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ content: {} }), { status: 200 }),
    );
    await expect(pushVaultToGitHub(CFG, 'tok', 'yaml', 'sha1')).rejects.toThrow(/missing updated blob SHA/);

    vi.useFakeTimers();
    fetchMock.mockImplementationOnce(
      (_url, init) =>
        new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => {
            const err = new Error('aborted');
            err.name = 'AbortError';
            reject(err);
          });
        }),
    );
    const p = pushVaultToGitHub(CFG, 'tok', 'yaml', 'sha1');
    const assertion = expect(p).rejects.toThrow(`timed out after ${DEFAULT_FETCH_TIMEOUT_MS}ms`);
    await vi.advanceTimersByTimeAsync(DEFAULT_FETCH_TIMEOUT_MS);
    await assertion;
  });
});
