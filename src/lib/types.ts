import { base64 } from '@scure/base';

export interface SyncConfig {
  owner: string;
  repo: string;
  branch: string;
  /** Path of the sops-encrypted YAML file inside the repo. */
  path: string;
}

export interface VaultEntry {
  /** "google.com" or "wordpress.com/codebam@riseup.net" — the pass-style path. */
  path: string;
  value: string;
}

export interface Vault {
  entries: VaultEntry[];
  lastModified?: string;
  sopsVersion?: string;
  /** Git blob sha the vault was fetched at ("" when decrypted from local cache). */
  sha: string;
  syncedAt: number;
  fromCache: boolean;
}

export interface AddEntryResult {
  /** Normalized pass-style entry path that was written. */
  path: string;
  /** New GitHub blob sha returned after pushing the encrypted vault. */
  sha: string;
  /** Epoch milliseconds when the push succeeded. */
  syncedAt: number;
}

/** Combine a primary service/issuer segment with an optional username/account segment. */
export function buildEntryPath(primary: string, secondary?: string): string {
  const p = primary.trim().replace(/^\/+|\/+$/g, '');
  const s = (secondary ?? '').trim().replace(/^\/+|\/+$/g, '');
  if (!p) return '';
  return s ? `${p}/${s}` : p;
}

export function valueToString(v: unknown): string {
  if (typeof v === 'string') return v;
  if (typeof v === 'boolean') return v ? 'True' : 'False';
  if (typeof v === 'number') return String(v);
  if (v instanceof Uint8Array) return base64.encode(v);
  return String(v);
}

/** Flatten the decrypted data tree into <path, value> leaves, avoiding `/` collisions. */
export function flattenVault(data: Record<string, unknown>): VaultEntry[] {
  const items: { segments: string[]; raw: string; value: string }[] = [];
  const walk = (v: unknown, path: string[]) => {
    if (v === null || v === undefined) {
      items.push({ segments: path, raw: path.join('/'), value: '' });
      return;
    }
    if (Array.isArray(v)) {
      v.forEach((el, i) => walk(el, [...path, String(i)]));
      return;
    }
    if (typeof v === 'object' && !(v instanceof Uint8Array)) {
      for (const [k, val] of Object.entries(v as Record<string, unknown>)) walk(val, [...path, k]);
      return;
    }
    items.push({ segments: path, raw: path.join('/'), value: valueToString(v) });
  };
  for (const [k, v] of Object.entries(data)) walk(v, [k]);

  const rawCounts = new Map<string, number>();
  for (const item of items) rawCounts.set(item.raw, (rawCounts.get(item.raw) ?? 0) + 1);
  const hasCollision = [...rawCounts.values()].some((c) => c > 1);
  if (!hasCollision) {
    return items.map(({ raw, value }) => ({ path: raw, value })).sort((a, b) => a.path.localeCompare(b.path));
  }

  // When keys collide after joining with `/`, escape `\` and `/` in every segment.
  const used = new Set<string>();
  return items
    .map(({ segments, value }) => {
      const base = segments.map((s) => s.replace(/\\/g, '\\\\').replace(/\//g, '\\/')).join('/');
      let path = base;
      let n = 2;
      while (used.has(path)) {
        path = `${base} (${n++})`;
      }
      used.add(path);
      return { path, value };
    })
    .sort((a, b) => a.path.localeCompare(b.path));
}
