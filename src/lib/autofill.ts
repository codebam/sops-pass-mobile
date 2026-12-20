import { findOtpauthUri, parseOtpauth, totp } from './totp';
import type { VaultEntry } from './types';

export interface ParsedCredential {
  entry: VaultEntry;
  path: string;
  domain: string | null;
  username: string | null;
  password: string | null;
  otpUri: string | null;
}

export interface AutofillTarget {
  webDomain?: string | null;
  webScheme?: string | null;
  appPackage?: string | null;
}

export type MatchKind = 'exact-domain' | 'subdomain' | 'app-package' | 'substring' | 'none';

export interface RankedCredential {
  credential: ParsedCredential;
  score: number;
  matchKind: MatchKind;
}

export interface AutofillPayload {
  username: string | null;
  password: string | null;
  otp: string | null;
}

const MULTI_PART_SUFFIXES = new Set([
  'co.uk',
  'org.uk',
  'ac.uk',
  'gov.uk',
  'me.uk',
  'net.uk',
  'com.au',
  'net.au',
  'org.au',
  'edu.au',
  'gov.au',
  'co.nz',
  'net.nz',
  'org.nz',
  'co.jp',
  'ne.jp',
  'or.jp',
  'ac.jp',
  'go.jp',
  'com.br',
  'net.br',
  'org.br',
  'com.cn',
  'net.cn',
  'org.cn',
  'com.mx',
  'com.tw',
  'com.hk',
  'com.sg',
  'co.kr',
  'co.in',
  'co.za',
  'co.il',
  'com.tr',
  'com.ar',
  'com.ua',
  'com.pl',
  'gc.ca',
  'github.io',
  'gitlab.io',
  'pages.dev',
  'vercel.app',
  'netlify.app',
  'ts.net',
  'amazonaws.com',
]);

// Shared hosting suffixes where sibling subdomains belong to unrelated services
// or tenants, so only exact host matches are allowed.
const EXACT_HOST_ONLY_SUFFIXES = new Set([
  'ts.net',
  'amazonaws.com',
]);

const NON_DOMAIN_EXTENSIONS = new Set([
  'yaml',
  'yml',
  'json',
  'txt',
  'key',
  'pem',
  'asc',
  'gpg',
  'pgp',
  'enc',
  'bak',
  'old',
  'pub',
  'crt',
  'cer',
  'p12',
  'kdbx',
  'csv',
  'md',
]);

const GENERIC_PACKAGE_SEGMENTS = new Set([
  'com',
  'org',
  'net',
  'io',
  'co',
  'app',
  'dev',
  'android',
  'mobile',
  'client',
  'main',
  'www',
  'inc',
  'ltd',
  'llc',
  'free',
  'pro',
  'beta',
  'alpha',
  'release',
  'official',
  'prod',
  'debug',
  'ui',
  'web',
  'auth',
  'login',
  'account',
  'accounts',
  'service',
  'services',
  'browser',
  'lite',
  'plus',
  'v2',
  'v3',
]);

const KNOWN_BROWSER_PACKAGES = new Set([
  'com.android.chrome',
  'com.chrome.beta',
  'com.chrome.dev',
  'com.chrome.canary',
  'org.chromium.webview_shell',
  'org.mozilla.firefox',
  'org.mozilla.firefox_beta',
  'org.mozilla.fenix',
  'org.mozilla.focus',
  'com.brave.browser',
  'com.brave.browser_beta',
  'com.brave.browser_nightly',
  'com.microsoft.emmx',
  'com.opera.browser',
  'com.opera.mini.native',
  'com.vivaldi.browser',
  'com.duckduckgo.mobile.android',
  'com.sec.android.app.sbrowser',
  'app.vanadium.browser',
  'org.cromite.cromite',
  'io.github.forkmaintainers.iceraven',
  'us.spotco.fennec_dos',
  'org.torproject.torbrowser',
]);

const REVERSE_DNS_TLDS = new Set([
  'com',
  'org',
  'net',
  'io',
  'co',
  'app',
  'dev',
  'ai',
  'me',
  'gg',
  'tv',
  'ca',
  'uk',
  'de',
  'fr',
  'jp',
  'au',
  'nl',
  'se',
  'ch',
  'eu',
  'edu',
  'gov',
  'xyz',
  'info',
  'biz',
  'sh',
  'so',
  'im',
  'is',
  'it',
  'es',
  'pl',
  'ru',
  'br',
  'in',
  'nz',
  'sg',
  'kr',
  'tw',
  'hk',
  'us',
]);

const DOMAIN_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/i;
const EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;

export function isKnownBrowserPackage(appPackage: string | null | undefined): boolean {
  if (!appPackage) return false;
  return KNOWN_BROWSER_PACKAGES.has(appPackage.trim().toLowerCase());
}

/**
 * Normalize a raw domain or URL string into a lowercase hostname without
 * scheme, userinfo, port, path, trailing dots, or leading `www.`.
 */
export function normalizeDomain(raw: string | null | undefined): string | null {
  if (!raw) return null;
  let s = raw.trim().toLowerCase();
  if (!s) return null;

  // Strip scheme (e.g. https://, http://)
  const schemeIdx = s.indexOf('://');
  if (schemeIdx >= 0) {
    s = s.slice(schemeIdx + 3);
  }

  // Strip path, query, fragment, and backslash (prevents evil.com\@github.com confusion)
  const cutIdx = s.search(/[/?#\\]/);
  if (cutIdx >= 0) {
    s = s.slice(0, cutIdx);
  }

  // Strip userinfo (user:pass@host)
  const atIdx = s.lastIndexOf('@');
  if (atIdx >= 0) {
    s = s.slice(atIdx + 1);
  }

  // Strip port (host:8443)
  const colonIdx = s.lastIndexOf(':');
  if (colonIdx >= 0 && !s.includes(']')) {
    s = s.slice(0, colonIdx);
  }

  s = s.replace(/^\.+|\.+$/g, '');
  if (s.startsWith('www.')) {
    s = s.slice(4);
  }

  if (!s || !looksLikeDomain(s)) return null;
  return s;
}

/** Return true if `segment` looks like a DNS domain name (not an email or filename). */
export function looksLikeDomain(segment: string): boolean {
  const s = segment.trim().toLowerCase();
  if (!s || s.includes('@') || s.includes(' ') || s.includes('/') || s.includes('\\')) return false;
  if (!DOMAIN_LABEL_RE.test(s)) return false;
  const parts = s.split('.');
  const tld = parts[parts.length - 1];
  if (tld.length < 2 || !/^[a-z]+$/.test(tld)) return false;
  if (NON_DOMAIN_EXTENSIONS.has(tld)) return false;
  return true;
}

function isExactHostOnlyDomain(host: string): boolean {
  const clean = host.trim().toLowerCase().replace(/^\.+|\.+$/g, '');
  for (const suffix of EXACT_HOST_ONLY_SUFFIXES) {
    if (clean === suffix || clean.endsWith(`.${suffix}`)) return true;
  }
  return false;
}

/** Return the registrable domain (eTLD+1) for a normalized hostname. */
export function getRegistrableDomain(host: string): string {
  const clean = host.trim().toLowerCase().replace(/^\.+|\.+$/g, '');
  const parts = clean.split('.').filter(Boolean);
  if (parts.length <= 2) return clean;
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (MULTI_PART_SUFFIXES.has(lastTwo) && parts.length >= 3) {
    return `${parts[parts.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
}

/** Extract the primary brand label from a registrable domain (e.g. `github.com` -> `github`). */
function registrableLabel(regDomain: string): string {
  const parts = regDomain.split('.');
  return parts[0] ?? regDomain;
}

/**
 * Derive candidate domains and brand tokens from an Android reverse-DNS package
 * name (e.g. `com.github.android` -> domains `['github.com']`, tokens `['github']`).
 */
export function parseAppPackage(appPackage: string | null | undefined): {
  domains: string[];
  tokens: string[];
} {
  if (!appPackage) return { domains: [], tokens: [] };
  const parts = appPackage
    .trim()
    .toLowerCase()
    .split('.')
    .filter((p) => p.length > 0);
  if (parts.length < 2) return { domains: [], tokens: [] };

  const domains: string[] = [];
  const addDomain = (candidate: string) => {
    const norm = normalizeDomain(candidate);
    if (norm && !domains.includes(norm)) domains.push(norm);
  };

  // Multi-part ccTLD reverse-DNS, e.g. uk.co.bbc.news -> bbc.co.uk
  if (parts.length >= 3) {
    const twoPartSuffix = `${parts[1]}.${parts[0]}`;
    if (MULTI_PART_SUFFIXES.has(twoPartSuffix) && parts[2]) {
      addDomain(`${parts[2]}.${twoPartSuffix}`);
    }
  }

  // Standard reverse-DNS, e.g. com.github.android -> github.com
  if (REVERSE_DNS_TLDS.has(parts[0]) && parts[1] && !GENERIC_PACKAGE_SEGMENTS.has(parts[1])) {
    addDomain(`${parts[1]}.${parts[0]}`);
  } else if (REVERSE_DNS_TLDS.has(parts[0]) && parts.length >= 3 && parts[1] === 'android' && parts[2]) {
    // e.g. com.android.something -> something.com (only if non-generic)
    if (!GENERIC_PACKAGE_SEGMENTS.has(parts[2])) {
      addDomain(`${parts[2]}.${parts[0]}`);
    }
  }

  const tokens: string[] = [];
  for (const part of parts) {
    if (part.length >= 3 && !GENERIC_PACKAGE_SEGMENTS.has(part) && !REVERSE_DNS_TLDS.has(part)) {
      if (!tokens.includes(part)) tokens.push(part);
    }
  }

  return { domains, tokens };
}

/** Parse a `VaultEntry` into structured credential fields for autofill. */
export function parseVaultEntry(entry: VaultEntry): ParsedCredential {
  const segments = entry.path
    .split('/')
    .map((s) => s.trim())
    .filter(Boolean);

  // Infer domain from path segments (first segment that looks like a domain).
  let pathDomain: string | null = null;
  let domainIndex = -1;
  for (let i = 0; i < segments.length; i++) {
    if (looksLikeDomain(segments[i])) {
      pathDomain = normalizeDomain(segments[i]);
      domainIndex = i;
      break;
    }
  }

  // Infer username from trailing path segment when a domain precedes it,
  // or when the trailing segment is explicitly an email address.
  let inferredUsername: string | null = null;
  if (domainIndex >= 0 && segments.length - 1 > domainIndex) {
    inferredUsername = segments[segments.length - 1];
  } else if (segments.length > 0 && EMAIL_RE.test(segments[segments.length - 1])) {
    inferredUsername = segments[segments.length - 1];
  }

  const lines = entry.value.split(/\r?\n/);
  const firstLine = lines[0] ?? '';
  const firstLineTrimmed = firstLine.trim();
  const otpUri = findOtpauthUri(entry.value);

  // Parse pass-style `key: value` metadata lines (lines 2+, and line 1 when it
  // starts a multi-line metadata block such as `username: alice\npassword: ...`).
  const kvLineRe = /^([a-zA-Z0-9_-]+)\s*:\s*(.+)$/;
  const userKeyPriority: Record<string, number> = {
    username: 4,
    user: 3,
    login: 2,
    email: 1,
  };
  const passwordKeys = new Set(['password', 'pass']);
  const domainKeys = new Set(['url', 'host', 'domain']);
  const isKnownKvLine = (raw: string): boolean => {
    const trimmed = raw.trim();
    if (!trimmed || trimmed.toLowerCase().startsWith('otpauth://')) return false;
    const match = kvLineRe.exec(trimmed);
    if (!match) return false;
    const key = match[1].toLowerCase();
    return key in userKeyPriority || passwordKeys.has(key) || domainKeys.has(key);
  };

  const firstLineIsMetadata =
    isKnownKvLine(firstLineTrimmed) &&
    lines.slice(1).some((raw) => {
      const t = raw.trim();
      if (!t) return false;
      return t.toLowerCase().startsWith('otpauth://') || isKnownKvLine(t);
    });

  let password: string | null =
    !firstLineIsMetadata &&
    firstLineTrimmed.length > 0 &&
    !firstLineTrimmed.toLowerCase().startsWith('otpauth://')
      ? firstLine
      : null;

  let explicitDomain: string | null = null;
  let explicitUser: string | null = null;
  let explicitUserPriority = -1;
  let explicitPassword: string | null = null;

  for (let i = firstLineIsMetadata ? 0 : 1; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line || line.toLowerCase().startsWith('otpauth://')) continue;
    const m = kvLineRe.exec(line);
    if (!m) continue;
    const key = m[1].toLowerCase();
    const val = m[2].trim();
    if (!val) continue;

    if (key in userKeyPriority) {
      const prio = userKeyPriority[key];
      if (prio > explicitUserPriority) {
        explicitUser = val;
        explicitUserPriority = prio;
      }
    } else if (firstLineIsMetadata && passwordKeys.has(key)) {
      if (explicitPassword === null) {
        explicitPassword = val;
      }
    } else if (domainKeys.has(key)) {
      if (!explicitDomain) {
        const norm = normalizeDomain(val);
        if (norm) explicitDomain = norm;
      }
    }
  }

  if (firstLineIsMetadata) {
    password = explicitPassword;
  }

  return {
    entry,
    path: entry.path,
    domain: explicitDomain ?? pathDomain,
    username: explicitUser ?? inferredUsername,
    password,
    otpUri,
  };
}

function scoreCredential(
  cred: ParsedCredential,
  target: AutofillTarget,
): { score: number; matchKind: MatchKind } {
  const rawWebDomain = target.webDomain?.trim() ?? '';
  const explicitScheme = target.webScheme?.trim().toLowerCase() || null;
  const schemeMatch = /^([a-z][a-z0-9+.-]*):\/\//i.exec(rawWebDomain);
  const rawScheme = schemeMatch?.[1]?.toLowerCase() ?? null;

  // A supplied web origin must be unambiguous HTTPS. Bare domains remain
  // supported for native/pre-API-28 clients that cannot supply webScheme.
  // Invalid supplied domains fail closed instead of enabling package inference.
  if (
    (rawWebDomain.includes('://') && !rawScheme) ||
    (explicitScheme && rawScheme && explicitScheme !== rawScheme) ||
    (explicitScheme && explicitScheme !== 'https') ||
    (rawScheme && rawScheme !== 'https')
  ) {
    return { score: 0, matchKind: 'none' };
  }

  const targetDomain = normalizeDomain(rawWebDomain);
  if (rawWebDomain && !targetDomain) {
    return { score: 0, matchKind: 'none' };
  }
  const targetReg = targetDomain ? getRegistrableDomain(targetDomain) : null;
  const entryDomain = cred.domain;
  const entryReg = entryDomain ? getRegistrableDomain(entryDomain) : null;
  const pathLower = cred.path.toLowerCase();
  const domainLower = entryDomain?.toLowerCase() ?? '';

  let bestScore = 0;
  let bestKind: MatchKind = 'none';
  const consider = (score: number, kind: MatchKind) => {
    if (score > bestScore) {
      bestScore = score;
      bestKind = kind;
    }
  };

  // 1. Web domain matching
  if (targetDomain && targetReg) {
    const exactHostOnly = isExactHostOnlyDomain(targetDomain);
    const barePublicSuffix = MULTI_PART_SUFFIXES.has(targetDomain);

    if (entryDomain && entryReg) {
      if (entryDomain === targetDomain) {
        // Exact host match (highest)
        consider(105, 'exact-domain');
      } else if (!exactHostOnly && !barePublicSuffix && entryDomain === targetReg) {
        // Entry is the exact registrable apex domain for a subdomain request
        // (e.g. entry `github.com` for `login.github.com`)
        consider(100, 'exact-domain');
      } else if (!exactHostOnly && !barePublicSuffix && entryReg === targetReg) {
        // Subdomain match (e.g. `gist.github.com` for `github.com` or `login.github.com`)
        consider(80, 'subdomain');
      }
    }

    // Substring fallback against web domain core label (require >= 4 chars to
    // avoid false positives such as `app.com` matching `apple.com`).
    if (!exactHostOnly && !barePublicSuffix) {
      const label = registrableLabel(targetReg);
      if (label.length >= 4 && (pathLower.includes(label) || domainLower.includes(label))) {
        consider(30, 'substring');
      }
    }
  }

  // 2. Reverse-DNS app package matching (skip browser packages when webDomain is present)
  const pkg = target.appPackage?.trim().toLowerCase() || null;
  const usePackage = Boolean(pkg) && (!targetDomain || !KNOWN_BROWSER_PACKAGES.has(pkg!));
  if (usePackage && pkg) {
    const parsedPkg = parseAppPackage(pkg);
    for (const pkgDomain of parsedPkg.domains) {
      const pkgReg = getRegistrableDomain(pkgDomain);
      if (entryDomain && entryReg) {
        if (entryDomain === pkgDomain || entryDomain === pkgReg) {
          consider(65, 'app-package');
        } else if (entryReg === pkgReg) {
          consider(55, 'app-package');
        }
      }
      const pkgLabel = registrableLabel(pkgReg);
      if (pkgLabel.length >= 4 && (pathLower.includes(pkgLabel) || domainLower.includes(pkgLabel))) {
        consider(35, 'substring');
      }
    }

    for (const token of parsedPkg.tokens) {
      if (token.length >= 4 && (pathLower.includes(token) || domainLower.includes(token))) {
        consider(30, 'substring');
      }
    }
  }

  return { score: bestScore, matchKind: bestKind };
}

/**
 * Parse, score, rank, and optionally filter vault entries against an Android
 * autofill target and an optional manual search query.
 */
export function rankAutofillEntries(
  entries: VaultEntry[],
  target: AutofillTarget,
  searchQuery?: string,
): RankedCredential[] {
  const needle = (searchQuery ?? '').trim().toLowerCase();

  const ranked: RankedCredential[] = [];
  for (const entry of entries) {
    const credential = parseVaultEntry(entry);
    if (needle) {
      const hayPath = credential.path.toLowerCase();
      const hayDomain = credential.domain?.toLowerCase() ?? '';
      const hayUser = credential.username?.toLowerCase() ?? '';
      if (!hayPath.includes(needle) && !hayDomain.includes(needle) && !hayUser.includes(needle)) {
        continue;
      }
    }
    const { score, matchKind } = scoreCredential(credential, target);
    ranked.push({ credential, score, matchKind });
  }

  ranked.sort((a, b) => {
    if (b.score !== a.score) return b.score - a.score;
    return a.credential.path.localeCompare(b.credential.path);
  });

  return ranked;
}

/**
 * Build the username / password / live TOTP payload to send back to Android
 * Autofill when the user selects a credential.
 */
export function extractAutofillPayload(
  credential: ParsedCredential,
  opts?: { includeOtp?: boolean; nowMs?: number },
): AutofillPayload {
  let otp: string | null = null;
  if (opts?.includeOtp && credential.otpUri) {
    const parsed = parseOtpauth(credential.otpUri);
    if (parsed) {
      try {
        otp = totp(parsed, opts.nowMs).code;
      } catch {
        otp = null;
      }
    }
  }
  return {
    username: credential.username,
    password: credential.password,
    otp,
  };
}
