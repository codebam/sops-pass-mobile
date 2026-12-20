/**
 * Fetch the sops-encrypted vault file from a (private) GitHub repo.
 * Uses the contents API: works for private repos with a fine-grained PAT
 * (Contents: Read) and needs no git plumbing.
 */
import { base64 } from '@scure/base';
import type { SyncConfig } from './types';
import { utf8Decode } from './utf8';

const MAX_CONTENTS_API = 1_000_000; // GitHub refuses to inline content above ~1 MB
export const DEFAULT_FETCH_TIMEOUT_MS = 15_000;

export interface VaultFetchOptions {
  /** Request timeout in milliseconds (default: 15_000). */
  timeoutMs?: number;
  /** Optional ETag from a previous response for conditional `If-None-Match` requests. */
  etag?: string;
  /** Optional external abort signal. */
  signal?: AbortSignal;
}

export interface VaultFetchResult {
  /** Raw encrypted YAML text (empty when `notModified` is true). */
  text: string;
  /** Git blob sha (identifies the revision; empty when `notModified` is true). */
  sha: string;
  size: number;
  /** ETag header returned by GitHub, if present. */
  etag?: string;
  /** True when GitHub responded with HTTP 304 Not Modified. */
  notModified?: boolean;
}

function formatWaitDuration(seconds: number): string {
  const s = Math.max(0, Math.ceil(seconds));
  if (s < 60) return `${s}s`;
  const mins = Math.floor(s / 60);
  const rem = s % 60;
  return rem === 0 ? `${mins}m` : `${mins}m ${rem}s`;
}

function parseRetryAfter(value: string | null, nowMs: number): string | null {
  if (!value) return null;
  const trimmed = value.trim();
  if (!trimmed) return null;
  if (/^\d+$/.test(trimmed)) {
    return `retry after ${formatWaitDuration(Number(trimmed))}`;
  }
  const dateMs = Date.parse(trimmed);
  if (Number.isFinite(dateMs)) {
    return `retry after ${formatWaitDuration((dateMs - nowMs) / 1000)}`;
  }
  return null;
}

function formatRateLimitError(status: number, headers: Headers, detail: string, nowMs = Date.now()): string {
  const parts: string[] = [];
  const remaining = headers.get('x-ratelimit-remaining');
  const reset = headers.get('x-ratelimit-reset');
  const retryAfter = headers.get('retry-after');

  const retryHint = parseRetryAfter(retryAfter, nowMs);
  if (retryHint) parts.push(retryHint);

  if (reset && /^\d+$/.test(reset.trim())) {
    const resetMs = Number(reset.trim()) * 1000;
    const waitSecs = Math.max(0, (resetMs - nowMs) / 1000);
    parts.push(`resets at ${new Date(resetMs).toISOString()} (in ${formatWaitDuration(waitSecs)})`);
  }
  if (remaining !== null && remaining.trim() !== '') {
    parts.push(`remaining: ${remaining.trim()}`);
  }

  const suffix = parts.length > 0 ? ` — ${parts.join(', ')}` : '';
  const msg = detail ? ` (${detail})` : '';
  return `GitHub ${status} rate limited${suffix}${msg}`;
}

export async function fetchVaultFromGitHub(
  cfg: SyncConfig,
  token: string,
  options: VaultFetchOptions = {},
): Promise<VaultFetchResult> {
  const repoPath = cfg.path
    .split('/')
    .map((p) => encodeURIComponent(p))
    .join('/');
  const url =
    `https://api.github.com/repos/${encodeURIComponent(cfg.owner)}/${encodeURIComponent(cfg.repo)}` +
    `/contents/${repoPath}?ref=${encodeURIComponent(cfg.branch)}`;
  const headers: Record<string, string> = {
    Accept: 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': 'sops-pass-mobile',
  };
  if (token) headers.Authorization = `Bearer ${token}`;
  if (options.etag) headers['If-None-Match'] = options.etag;

  const timeoutMs = options.timeoutMs ?? DEFAULT_FETCH_TIMEOUT_MS;
  const controller = new AbortController();
  let timedOut = false;
  const timer =
    timeoutMs > 0
      ? setTimeout(() => {
          timedOut = true;
          controller.abort();
        }, timeoutMs)
      : undefined;
  const onExternalAbort = () => controller.abort();
  if (options.signal) {
    if (options.signal.aborted) {
      controller.abort();
    } else {
      options.signal.addEventListener('abort', onExternalAbort, { once: true });
    }
  }

  try {
    let res: Response;
    try {
      res = await fetch(url, { headers, signal: controller.signal });
    } catch (e) {
      if (timedOut) {
        throw new Error(`request to api.github.com timed out after ${timeoutMs}ms`);
      }
      if (options.signal?.aborted || (e instanceof Error && e.name === 'AbortError')) {
        throw new Error('request to api.github.com was aborted');
      }
      throw new Error(`network error contacting api.github.com: ${e instanceof Error ? e.message : e}`);
    }

    const etag = res.headers.get('etag') ?? undefined;
    if (res.status === 304) {
      return { text: '', sha: '', size: 0, etag: etag ?? options.etag, notModified: true };
    }

    if (!res.ok) {
      const body = await res.text().catch(() => '');
      let detail = body.slice(0, 200);
      try {
        const j = JSON.parse(body) as { message?: string };
        if (j.message) detail = j.message;
      } catch {
        /* keep raw snippet */
      }
      if (res.status === 404) {
        throw new Error(
          `GitHub 404 for ${cfg.owner}/${cfg.repo}/${cfg.path}@${cfg.branch}. ` +
            `Check owner/repo/path/branch and that the token has "Contents: Read" (${detail})`,
        );
      }
      if (res.status === 401) {
        throw new Error(`GitHub 401 — token invalid or expired (${detail})`);
      }
      if (
        res.status === 429 ||
        (res.status === 403 &&
          (res.headers.get('x-ratelimit-remaining')?.trim() === '0' ||
            res.headers.has('retry-after') ||
            /rate limit/i.test(detail)))
      ) {
        throw new Error(formatRateLimitError(res.status, res.headers, detail));
      }
      if (res.status === 403) {
        throw new Error(`GitHub 403 — access denied; check token permissions ("Contents: Read") (${detail})`);
      }
      throw new Error(`GitHub ${res.status}: ${detail}`);
    }

    const j = (await res.json()) as unknown;
    if (Array.isArray(j)) {
      throw new Error(
        `GitHub path "${cfg.path}" is a directory (${j.length} entries), not a file. Set the path to your encrypted YAML file.`,
      );
    }
    if (!j || typeof j !== 'object') throw new Error('unexpected GitHub response');
    const file = j as { content?: string; encoding?: string; sha?: string; size?: number; type?: string };
    if (file.type && file.type !== 'file') {
      throw new Error(`GitHub path "${cfg.path}" is a ${file.type}, not a file.`);
    }
    if (file.encoding === 'none' || typeof file.content !== 'string' || file.content === '') {
      throw new Error(`GitHub returned no inline content (file > ${MAX_CONTENTS_API} bytes?) — reduce the store size`);
    }
    const text = utf8Decode(base64.decode(file.content.replace(/\s+/g, '')));
    return {
      text,
      sha: String(file.sha ?? ''),
      size: typeof file.size === 'number' ? file.size : text.length,
      etag,
      notModified: false,
    };
  } finally {
    if (timer !== undefined) clearTimeout(timer);
    options.signal?.removeEventListener('abort', onExternalAbort);
  }
}
