import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { base64 } from '@scure/base';
import { DEFAULT_FETCH_TIMEOUT_MS, fetchVaultFromGitHub } from '../github';
import type { SyncConfig } from '../types';
import { utf8Encode } from '../utf8';

const CFG: SyncConfig = {
  owner: 'codebam',
  repo: 'nixos',
  branch: 'master',
  path: 'secrets/passwords.enc.yaml',
};

function encodeBase64Content(text: string): string {
  // Insert newlines like GitHub's contents API does.
  return base64.encode(utf8Encode(text)).replace(/(.{16})/g, '$1\n');
}

describe('fetchVaultFromGitHub (SPM-12, SPM-20)', () => {
  const fetchMock = vi.fn<typeof fetch>();

  beforeEach(() => {
    fetchMock.mockReset();
    vi.stubGlobal('fetch', fetchMock);
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it('decodes UTF-8 content via utf8Decode without relying on global TextDecoder', async () => {
    const sample = 'secret: café 🔐 naïve\nsops:\n  version: 3.9.0\n';
    const textDecoderSpy = vi.fn(function (this: unknown) {
      throw new Error('global TextDecoder must not be used');
    });
    const prevTextDecoder = globalThis.TextDecoder;
    const mockRes = {
      ok: true,
      status: 200,
      headers: new Headers({ 'content-type': 'application/json', etag: '"etag-abc"' }),
      json: async () => ({
        type: 'file',
        encoding: 'base64',
        content: encodeBase64Content(sample),
        sha: 'deadbeef',
        size: 48,
      }),
    } as unknown as Response;

    let res: Awaited<ReturnType<typeof fetchVaultFromGitHub>>;
    vi.stubGlobal('TextDecoder', textDecoderSpy);
    try {
      fetchMock.mockResolvedValueOnce(mockRes);
      res = await fetchVaultFromGitHub(CFG, 'ghp_tok');
    } finally {
      vi.stubGlobal('TextDecoder', prevTextDecoder);
    }

    expect(textDecoderSpy).not.toHaveBeenCalled();
    expect(res).toEqual({
      text: sample,
      sha: 'deadbeef',
      size: 48,
      etag: '"etag-abc"',
      notModified: false,
    });

    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe(
      'https://api.github.com/repos/codebam/nixos/contents/secrets/passwords.enc.yaml?ref=master',
    );
    const headers = init?.headers as Record<string, string>;
    expect(headers.Authorization).toBe('Bearer ghp_tok');
    expect(headers['If-None-Match']).toBeUndefined();
    expect(init?.signal).toBeInstanceOf(AbortSignal);
  });

  it('sends If-None-Match and returns notModified on HTTP 304', async () => {
    fetchMock.mockResolvedValueOnce(
      new Response(null, {
        status: 304,
        headers: { etag: '"etag-v2"' },
      }),
    );

    const res = await fetchVaultFromGitHub(CFG, '', { etag: '"etag-v1"' });
    expect(res).toEqual({
      text: '',
      sha: '',
      size: 0,
      etag: '"etag-v2"',
      notModified: true,
    });

    const headers = fetchMock.mock.calls[0][1]?.headers as Record<string, string>;
    expect(headers.Authorization).toBeUndefined();
    expect(headers['If-None-Match']).toBe('"etag-v1"');
  });

  it('falls back to request etag when 304 response omits ETag header', async () => {
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 304 }));
    const res = await fetchVaultFromGitHub(CFG, 'tok', { etag: '"etag-cached"' });
    expect(res.notModified).toBe(true);
    expect(res.etag).toBe('"etag-cached"');
  });

  it('aborts hung requests after the default timeout', async () => {
    vi.useFakeTimers();
    fetchMock.mockImplementationOnce(
      (_url, init) =>
        new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => {
            const err = new Error('The operation was aborted.');
            err.name = 'AbortError';
            reject(err);
          });
        }),
    );

    const promise = fetchVaultFromGitHub(CFG, 'tok');
    const assertion = expect(promise).rejects.toThrow(`timed out after ${DEFAULT_FETCH_TIMEOUT_MS}ms`);
    await vi.advanceTimersByTimeAsync(DEFAULT_FETCH_TIMEOUT_MS);
    await assertion;
  });

  it('aborts when a custom short timeout expires or external signal aborts', async () => {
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
    await expect(fetchVaultFromGitHub(CFG, 'tok', { timeoutMs: 20 })).rejects.toThrow('timed out after 20ms');

    const external = new AbortController();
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
    const p = fetchVaultFromGitHub(CFG, 'tok', { signal: external.signal });
    external.abort();
    await expect(p).rejects.toThrow('aborted');
  });

  it('formats 403 rate-limit errors with X-RateLimit-Remaining and X-RateLimit-Reset', async () => {
    const resetSec = Math.floor(Date.now() / 1000) + 125;
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ message: 'API rate limit exceeded' }), {
        status: 403,
        headers: {
          'x-ratelimit-remaining': '0',
          'x-ratelimit-reset': String(resetSec),
        },
      }),
    );

    let msg = '';
    try {
      await fetchVaultFromGitHub(CFG, 'tok');
    } catch (e) {
      msg = e instanceof Error ? e.message : String(e);
    }
    expect(msg).toContain('GitHub 403 rate limited');
    expect(msg).toContain('remaining: 0');
    expect(msg).toContain(new Date(resetSec * 1000).toISOString());
    expect(msg).toContain('API rate limit exceeded');
  });

  it('formats 429 rate-limit errors with numeric and HTTP-date Retry-After', async () => {
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ message: 'You have exceeded a secondary rate limit' }), {
        status: 429,
        headers: { 'retry-after': '42' },
      }),
    );
    await expect(fetchVaultFromGitHub(CFG, 'tok')).rejects.toThrow(
      /GitHub 429 rate limited.*retry after 42s.*secondary rate limit/,
    );

    const futureDate = new Date(Date.now() + 90_000).toUTCString();
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ message: 'Slow down' }), {
        status: 429,
        headers: { 'retry-after': futureDate },
      }),
    );
    await expect(fetchVaultFromGitHub(CFG, 'tok')).rejects.toThrow(/GitHub 429 rate limited.*retry after 1m \d+s/);
  });

  it('distinguishes 403 permission errors from rate limits and handles 401/404', async () => {
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ message: 'Resource not accessible by personal access token' }), {
        status: 403,
      }),
    );
    await expect(fetchVaultFromGitHub(CFG, 'tok')).rejects.toThrow(/GitHub 403 — access denied.*Contents: Read/);

    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ message: 'Bad credentials' }), { status: 401 }),
    );
    await expect(fetchVaultFromGitHub(CFG, 'tok')).rejects.toThrow('GitHub 401 — token invalid or expired (Bad credentials)');

    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ message: 'Not Found' }), { status: 404 }),
    );
    await expect(fetchVaultFromGitHub(CFG, 'tok')).rejects.toThrow(/GitHub 404 for codebam\/nixos\/secrets\/passwords\.enc\.yaml@master/);
  });

  it('treats directory JSON array and non-file objects clearly instead of reporting file size', async () => {
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify([{ name: 'a.yaml', type: 'file' }, { name: 'b.yaml', type: 'file' }]), {
        status: 200,
      }),
    );
    await expect(fetchVaultFromGitHub(CFG, 'tok')).rejects.toThrow(
      'GitHub path "secrets/passwords.enc.yaml" is a directory (2 entries), not a file.',
    );

    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ type: 'symlink', target: '../other.yaml' }), { status: 200 }),
    );
    await expect(fetchVaultFromGitHub(CFG, 'tok')).rejects.toThrow(
      'GitHub path "secrets/passwords.enc.yaml" is a symlink, not a file.',
    );

    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ type: 'file', encoding: 'none', content: '' }), { status: 200 }),
    );
    await expect(fetchVaultFromGitHub(CFG, 'tok')).rejects.toThrow(/no inline content/);
  });
});
