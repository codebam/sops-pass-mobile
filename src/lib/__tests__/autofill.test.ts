import { describe, expect, it } from 'vitest';
import {
  extractAutofillPayload,
  getRegistrableDomain,
  isKnownBrowserPackage,
  normalizeDomain,
  parseAppPackage,
  parseVaultEntry,
  rankAutofillEntries,
} from '../autofill';
import type { VaultEntry } from '../types';

describe('autofill domain & package helpers', () => {
  it('normalizes URLs, ports, paths, and www prefixes', () => {
    expect(normalizeDomain('https://www.GitHub.com:443/login?next=/')).toBe('github.com');
    expect(normalizeDomain('http://login.example.co.uk/auth')).toBe('login.example.co.uk');
    expect(normalizeDomain('api.service.io:8443')).toBe('api.service.io');
    expect(normalizeDomain('user@mail.riseup.net')).toBe('mail.riseup.net');
    expect(normalizeDomain('https://evil.com\\@github.com')).toBe('evil.com');
    expect(normalizeDomain('evil.com\\@github.com')).toBe('evil.com');
    expect(normalizeDomain('\\@github.com')).toBeNull();
    expect(normalizeDomain('not-a-domain')).toBeNull();
    expect(normalizeDomain('secrets.yaml')).toBeNull();
    expect(normalizeDomain('')).toBeNull();
    expect(normalizeDomain(null)).toBeNull();
  });

  it('extracts registrable domains including multi-part public suffixes', () => {
    expect(getRegistrableDomain('github.com')).toBe('github.com');
    expect(getRegistrableDomain('gist.github.com')).toBe('github.com');
    expect(getRegistrableDomain('a.b.example.co.uk')).toBe('example.co.uk');
    expect(getRegistrableDomain('auth.service.com.au')).toBe('service.com.au');
    expect(getRegistrableDomain('alice.github.io')).toBe('alice.github.io');
    expect(getRegistrableDomain('sub.alice.github.io')).toBe('alice.github.io');
    expect(getRegistrableDomain('alice.gitlab.io')).toBe('alice.gitlab.io');
    expect(getRegistrableDomain('site.pages.dev')).toBe('site.pages.dev');
    expect(getRegistrableDomain('app.vercel.app')).toBe('app.vercel.app');
    expect(getRegistrableDomain('app.netlify.app')).toBe('app.netlify.app');
    expect(getRegistrableDomain('tail123.ts.net')).toBe('tail123.ts.net');
    expect(getRegistrableDomain('s3.amazonaws.com')).toBe('s3.amazonaws.com');
  });

  it('derives reverse-DNS domains and tokens from Android package names', () => {
    expect(parseAppPackage('com.github.android')).toEqual({
      domains: ['github.com'],
      tokens: ['github'],
    });
    expect(parseAppPackage('uk.co.bbc.news')).toEqual({
      domains: ['bbc.co.uk'],
      tokens: ['bbc', 'news'],
    });
    expect(parseAppPackage('org.wikipedia')).toEqual({
      domains: ['wikipedia.org'],
      tokens: ['wikipedia'],
    });
    expect(parseAppPackage('com.td')).toEqual({
      domains: ['td.com'],
      tokens: [],
    });
    expect(parseAppPackage('com.td.android')).toEqual({
      domains: ['td.com'],
      tokens: [],
    });
  });
});

describe('parseVaultEntry', () => {
  it('parses single-line domain/username entries', () => {
    const parsed = parseVaultEntry({ path: 'github.com/codebam', value: 's3cr3t-pass' });
    expect(parsed.path).toBe('github.com/codebam');
    expect(parsed.domain).toBe('github.com');
    expect(parsed.username).toBe('codebam');
    expect(parsed.password).toBe('s3cr3t-pass');
    expect(parsed.otpUri).toBeNull();
  });

  it('parses nested folder paths with domain and email username', () => {
    const parsed = parseVaultEntry({
      path: 'mail/wordpress.com/codebam@riseup.net',
      value: 'wp-hunter2',
    });
    expect(parsed.domain).toBe('wordpress.com');
    expect(parsed.username).toBe('codebam@riseup.net');
    expect(parsed.password).toBe('wp-hunter2');
    expect(parsed.otpUri).toBeNull();
  });

  it('does not infer a bogus username when no domain precedes a generic path segment', () => {
    const parsed = parseVaultEntry({ path: 'work/router-pin', value: '123456' });
    expect(parsed.domain).toBeNull();
    expect(parsed.username).toBeNull();
    expect(parsed.password).toBe('123456');
  });

  it('infers email username even when no domain folder exists', () => {
    const parsed = parseVaultEntry({ path: 'accounts/alice@example.com', value: 'pw-alice' });
    expect(parsed.domain).toBeNull();
    expect(parsed.username).toBe('alice@example.com');
    expect(parsed.password).toBe('pw-alice');
  });

  it('parses multiline pass-style entries and overrides inferred domain/username', () => {
    const parsed = parseVaultEntry({
      path: 'github.com/old-user',
      value: [
        'super-secret-password',
        'username: codebam',
        'email: fallback@example.com',
        'url: https://enterprise.github.com/login',
        'otpauth://totp/GitHub:codebam?secret=JBSWY3DPEHPK3PXP&issuer=GitHub',
      ].join('\n'),
    });
    expect(parsed.password).toBe('super-secret-password');
    expect(parsed.username).toBe('codebam');
    expect(parsed.domain).toBe('enterprise.github.com');
    expect(parsed.otpUri).toBe('otpauth://totp/GitHub:codebam?secret=JBSWY3DPEHPK3PXP&issuer=GitHub');
  });

  it('supports user:, login:, email:, host:, and domain: metadata lines', () => {
    const a = parseVaultEntry({ path: 'infra/db', value: 'p1\nuser: root\nhost: db.internal.example.org:5432' });
    expect(a.username).toBe('root');
    expect(a.domain).toBe('db.internal.example.org');

    const b = parseVaultEntry({ path: 'infra/panel', value: 'p2\nlogin: admin\ndomain: panel.example.net' });
    expect(b.username).toBe('admin');
    expect(b.domain).toBe('panel.example.net');

    const c = parseVaultEntry({ path: 'infra/mail', value: 'p3\nemail: ops@example.com' });
    expect(c.username).toBe('ops@example.com');
  });

  it('treats line-1 otpauth:// URI as OTP-only (password is null)', () => {
    const parsed = parseVaultEntry({
      path: 'otp-sample/work',
      value: 'otpauth://totp/Acme:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Acme',
    });
    expect(parsed.password).toBeNull();
    expect(parsed.otpUri).toBe('otpauth://totp/Acme:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Acme');
  });

  it('parses line-1 key:value entries without turning username into password', () => {
    const a = parseVaultEntry({
      path: 'example.com/alice',
      value: 'username: alice\npassword: hunter2\notpauth://totp/X:y?secret=JBSWY3DPEHPK3PXP\n',
    });
    expect(a.username).toBe('alice');
    expect(a.password).toBe('hunter2');
    expect(a.otpUri).toBe('otpauth://totp/X:y?secret=JBSWY3DPEHPK3PXP');

    const b = parseVaultEntry({
      path: 'infra/api',
      value: 'url: https://api.example.org\nuser: bob\npass: s3cr3t\n',
    });
    expect(b.domain).toBe('api.example.org');
    expect(b.username).toBe('bob');
    expect(b.password).toBe('s3cr3t');

    const c = parseVaultEntry({
      path: 'example.com/otp-only',
      value: 'username: alice\notpauth://totp/X:y?secret=JBSWY3DPEHPK3PXP',
    });
    expect(c.username).toBe('alice');
    expect(c.password).toBeNull();
    expect(c.otpUri).toBe('otpauth://totp/X:y?secret=JBSWY3DPEHPK3PXP');

    // A regular password containing a colon stays intact when line 1 is not a known KV key.
    const d = parseVaultEntry({
      path: 'example.com/colon',
      value: 'my:colon:password\nusername: alice',
    });
    expect(d.password).toBe('my:colon:password');
    expect(d.username).toBe('alice');
  });

  it('extracts live TOTP code in extractAutofillPayload when includeOtp is true', () => {
    // RFC 6238 test vector: secret GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ ("12345678901234567890"), SHA1, t=59s -> 287082 (6 digits)
    const entry: VaultEntry = {
      path: 'github.com/codebam',
      value: 'pw123\notpauth://totp/GitHub:codebam?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=6&period=30',
    };
    const parsed = parseVaultEntry(entry);
    const withOtp = extractAutofillPayload(parsed, { includeOtp: true, nowMs: 59_000 });
    expect(withOtp).toEqual({
      username: 'codebam',
      password: 'pw123',
      otp: '287082',
    });

    const withoutOtp = extractAutofillPayload(parsed, { includeOtp: false, nowMs: 59_000 });
    expect(withoutOtp).toEqual({
      username: 'codebam',
      password: 'pw123',
      otp: null,
    });
  });
});

describe('rankAutofillEntries', () => {
  const vault: VaultEntry[] = [
    { path: 'unrelated/bank', value: 'bank-pw' },
    { path: 'notes/github-recovery', value: 'rec-pw' },
    { path: 'gist.github.com/codebam', value: 'gist-pw' },
    { path: 'github.com/codebam', value: 'gh-pw' },
    { path: 'login.github.com/sso-user', value: 'sso-pw' },
    { path: 'reddit.com/codebam', value: 'reddit-pw' },
    { path: 'mail/wordpress.com/codebam@riseup.net', value: 'wp-pw' },
  ];

  it('ranks exact registrable-domain match highest, subdomain next, substring fallback after', () => {
    const ranked = rankAutofillEntries(vault, { webDomain: 'github.com', appPackage: 'com.android.chrome' });

    expect(ranked[0].credential.path).toBe('github.com/codebam');
    expect(ranked[0].matchKind).toBe('exact-domain');

    const subdomains = ranked.slice(1, 3).map((r) => r.credential.path);
    expect(subdomains).toEqual(['gist.github.com/codebam', 'login.github.com/sso-user']);
    expect(ranked[1].matchKind).toBe('subdomain');
    expect(ranked[2].matchKind).toBe('subdomain');

    expect(ranked[3].credential.path).toBe('notes/github-recovery');
    expect(ranked[3].matchKind).toBe('substring');

    // Non-matching entries remain present below for manual selection
    expect(ranked.length).toBe(vault.length);
    expect(ranked[4].matchKind).toBe('none');
    expect(ranked[4].score).toBe(0);
  });

  it('ranks exact host, apex registrable domain, sibling subdomain, app-package, and substring in strict order', () => {
    const entries: VaultEntry[] = [
      { path: 'notes/example-key', value: 'sub-pw' },
      { path: 'github.com/codebam', value: 'pkg-pw' },
      { path: 'blog.example.com/alice', value: 'sibling-pw' },
      { path: 'example.com/alice', value: 'apex-pw' },
      { path: 'login.example.com/alice', value: 'exact-pw' },
      { path: 'other/entry', value: 'other-pw' },
    ];

    const ranked = rankAutofillEntries(entries, {
      webDomain: 'login.example.com',
      appPackage: 'com.github.android',
    });

    expect(ranked.map((r) => r.credential.path)).toEqual([
      'login.example.com/alice',
      'example.com/alice',
      'blog.example.com/alice',
      'github.com/codebam',
      'notes/example-key',
      'other/entry',
    ]);
    expect(ranked.map((r) => r.matchKind)).toEqual([
      'exact-domain',
      'exact-domain',
      'subdomain',
      'app-package',
      'substring',
      'none',
    ]);
    // Strict score descent across tiers
    expect(ranked[0].score).toBeGreaterThan(ranked[1].score);
    expect(ranked[1].score).toBeGreaterThan(ranked[2].score);
    expect(ranked[2].score).toBeGreaterThan(ranked[3].score);
    expect(ranked[3].score).toBeGreaterThan(ranked[4].score);
    expect(ranked[4].score).toBeGreaterThan(ranked[5].score);
  });

  it('matches reverse-DNS native Android app packages when webDomain is absent', () => {
    const ranked = rankAutofillEntries(vault, { webDomain: null, appPackage: 'com.github.android' });
    expect(ranked[0].credential.path).toBe('github.com/codebam');
    expect(ranked[0].matchKind).toBe('app-package');
    expect(ranked[1].credential.path).toBe('gist.github.com/codebam');
    expect(ranked[1].matchKind).toBe('app-package');
    expect(ranked[2].credential.path).toBe('login.github.com/sso-user');
    expect(ranked[2].matchKind).toBe('app-package');
    expect(ranked[3].credential.path).toBe('notes/github-recovery');
    expect(ranked[3].matchKind).toBe('substring');
  });

  it('does not pollute browser webDomain results with the browser app package', () => {
    const entries: VaultEntry[] = [
      { path: 'mozilla.org/alice', value: 'ff-pw' },
      { path: 'wordpress.com/codebam@riseup.net', value: 'wp-pw' },
    ];
    const ranked = rankAutofillEntries(entries, {
      webDomain: 'wordpress.com',
      appPackage: 'org.mozilla.firefox',
    });
    expect(ranked[0].credential.path).toBe('wordpress.com/codebam@riseup.net');
    expect(ranked[0].matchKind).toBe('exact-domain');
    expect(ranked[1].credential.path).toBe('mozilla.org/alice');
    expect(ranked[1].matchKind).toBe('none');
    expect(ranked[1].score).toBe(0);
  });

  it('allows manual search across all entries even when target matches something else', () => {
    const ranked = rankAutofillEntries(vault, { webDomain: 'github.com' }, 'riseup');
    expect(ranked).toHaveLength(1);
    expect(ranked[0].credential.path).toBe('mail/wordpress.com/codebam@riseup.net');
  });

  it('matches com.td, com.td.android, and easyweb.td.com against td.com and td.com/user entries', () => {
    const tdVault: VaultEntry[] = [
      { path: 'unrelated/notes', value: 'note-pw' },
      { path: 'github.com/codebam', value: 'gh-pw' },
      { path: 'td.com', value: 'td-apex-pw\nusername: 4724000012345678' },
      { path: 'td.com/user', value: 'td-user-pw' },
      { path: 'easyweb.td.com/alice', value: 'td-easyweb-pw' },
    ];

    const nativeTd = rankAutofillEntries(tdVault, { webDomain: null, appPackage: 'com.td' });
    expect(nativeTd.slice(0, 3).map((r) => r.credential.path)).toEqual([
      'td.com',
      'td.com/user',
      'easyweb.td.com/alice',
    ]);
    expect(nativeTd[0].matchKind).toBe('app-package');
    expect(nativeTd[1].matchKind).toBe('app-package');
    expect(nativeTd[2].matchKind).toBe('app-package');
    expect(nativeTd[3].score).toBe(0);

    const nativeTdAndroid = rankAutofillEntries(tdVault, {
      webDomain: null,
      appPackage: 'com.td.android',
    });
    expect(nativeTdAndroid.slice(0, 3).map((r) => r.credential.path)).toEqual([
      'td.com',
      'td.com/user',
      'easyweb.td.com/alice',
    ]);
    expect(nativeTdAndroid[0].matchKind).toBe('app-package');
    expect(nativeTdAndroid[1].matchKind).toBe('app-package');

    const vanadiumEasyweb = rankAutofillEntries(tdVault, {
      webDomain: 'easyweb.td.com',
      appPackage: 'app.vanadium.browser',
    });
    expect(vanadiumEasyweb.slice(0, 3).map((r) => r.credential.path)).toEqual([
      'easyweb.td.com/alice',
      'td.com',
      'td.com/user',
    ]);
    expect(vanadiumEasyweb[0].matchKind).toBe('exact-domain');
    expect(vanadiumEasyweb[1].matchKind).toBe('exact-domain');
    expect(vanadiumEasyweb[2].matchKind).toBe('exact-domain');
    expect(vanadiumEasyweb[3].score).toBe(0);
  });

  it('does not cross-match unrelated tenants on shared hosting suffixes (SPM-14)', () => {
    const entries: VaultEntry[] = [
      { path: 'alice.github.io/alice', value: 'gh-pages-pw' },
      { path: 'sub.alice.github.io/alice', value: 'gh-sub-pw' },
      { path: 'svc1.tail123.ts.net/admin', value: 'ts-pw' },
      { path: 'app1.us-east-1.amazonaws.com/root', value: 'aws-pw' },
      { path: 'team-a.vercel.app/admin', value: 'vercel-pw' },
    ];

    const ghOther = rankAutofillEntries(entries, { webDomain: 'bob.github.io' });
    expect(ghOther.every((r) => r.score === 0)).toBe(true);

    const ghSub = rankAutofillEntries(entries, { webDomain: 'alice.github.io' });
    expect(ghSub[0].credential.path).toBe('alice.github.io/alice');
    expect(ghSub[0].matchKind).toBe('exact-domain');
    expect(ghSub[1].credential.path).toBe('sub.alice.github.io/alice');
    expect(ghSub[1].matchKind).toBe('subdomain');

    const tsOther = rankAutofillEntries(entries, { webDomain: 'svc2.tail123.ts.net' });
    expect(tsOther.every((r) => r.score === 0)).toBe(true);

    const tsExact = rankAutofillEntries(entries, { webDomain: 'svc1.tail123.ts.net' });
    expect(tsExact[0].credential.path).toBe('svc1.tail123.ts.net/admin');
    expect(tsExact[0].matchKind).toBe('exact-domain');
    expect(tsExact[1].score).toBe(0);

    const awsOther = rankAutofillEntries(entries, { webDomain: 'app2.us-east-1.amazonaws.com' });
    expect(awsOther.every((r) => r.score === 0)).toBe(true);

    const vercelOther = rankAutofillEntries(entries, { webDomain: 'team-b.vercel.app' });
    expect(vercelOther.every((r) => r.score === 0)).toBe(true);
  });

  it('rejects backslash-@ domain confusion and bare shared suffix matching (SPM-14)', () => {
    const entries: VaultEntry[] = [
      { path: 'github.com/codebam', value: 'gh-pw' },
    ];
    const confused = rankAutofillEntries(entries, { webDomain: 'https://evil.com\\@github.com' });
    expect(confused[0].score).toBe(0);
    expect(confused[0].matchKind).toBe('none');

    const bareSuffix = rankAutofillEntries(entries, { webDomain: 'github.io' });
    expect(bareSuffix[0].score).toBe(0);
    expect(bareSuffix[0].matchKind).toBe('none');
  });

  it('does not trigger 3-char substring false positives like app.com -> apple.com (SPM-14)', () => {
    const entries: VaultEntry[] = [
      { path: 'apple.com/me', value: 'apple-pw' },
      { path: 'notes/my-app-token', value: 'app-pw' },
    ];
    const ranked = rankAutofillEntries(entries, { webDomain: 'app.com' });
    expect(ranked.every((r) => r.score === 0)).toBe(true);
    expect(ranked.every((r) => r.matchKind === 'none')).toBe(true);
  });

  it('httpOrigin_doesNotSilentlyMatchHttpsEntry', () => {
    const entries: VaultEntry[] = [{ path: 'bank.com/alice', value: 'bank-pw' }];
    const targets = [
      { webDomain: 'http://bank.com', appPackage: 'com.android.chrome' },
      { webDomain: 'http://bank.com', webScheme: 'http', appPackage: 'com.android.chrome' },
      { webDomain: 'bank.com', webScheme: 'http', appPackage: 'com.android.chrome' },
    ];

    for (const target of targets) {
      const ranked = rankAutofillEntries(entries, target);
      expect(ranked[0].score).toBe(0);
      expect(ranked[0].matchKind).toBe('none');
    }
  });

  it('contentScheme_isNotHttpsCredentialOrigin', () => {
    const entries: VaultEntry[] = [{ path: 'bank.com/alice', value: 'bank-pw' }];
    for (const webDomain of ['content://bank.com', 'file://bank.com', 'custom://bank.com']) {
      const ranked = rankAutofillEntries(entries, {
        webDomain,
        appPackage: 'com.android.chrome',
      });
      expect(ranked[0].score).toBe(0);
      expect(ranked[0].matchKind).toBe('none');
    }
  });

  it('conflictingSchemeMetadata_failsClosed', () => {
    const entries: VaultEntry[] = [{ path: 'bank.com/alice', value: 'bank-pw' }];
    for (const target of [
      { webDomain: 'https://bank.com', webScheme: 'http' },
      { webDomain: 'http://bank.com', webScheme: 'https' },
      { webDomain: 'bank.com', webScheme: 'file' },
    ]) {
      const ranked = rankAutofillEntries(entries, target);
      expect(ranked[0].score).toBe(0);
      expect(ranked[0].matchKind).toBe('none');
    }

    const https = rankAutofillEntries(entries, {
      webDomain: 'HTTPS://BANK.COM.:443/login',
      webScheme: 'HTTPS',
    });
    expect(https[0].score).toBe(105);
    expect(https[0].matchKind).toBe('exact-domain');
  });

  it('invalidBrowserDomain_doesNotFallBackToChromePackage', () => {
    const entries: VaultEntry[] = [{ path: 'chrome.com/alice', value: 'chrome-pw' }];
    for (const webDomain of ['not-a-domain', 'https://***']) {
      const ranked = rankAutofillEntries(entries, {
        webDomain,
        appPackage: 'com.android.chrome',
      });
      expect(ranked[0].score).toBe(0);
      expect(ranked[0].matchKind).toBe('none');
    }
  });

  it('unicodeNormalizationFailure_failsClosed', () => {
    const ranked = rankAutofillEntries([{ path: 'chrome.com/alice', value: 'chrome-pw' }], {
      webDomain: 'https://пример.испытание',
      appPackage: 'com.android.chrome',
    });
    expect(ranked[0].score).toBe(0);
    expect(ranked[0].matchKind).toBe('none');
  });

  it('identifies known browser packages accurately', () => {
    expect(isKnownBrowserPackage('com.android.chrome')).toBe(true);
    expect(isKnownBrowserPackage('ORG.MOZILLA.FIREFOX')).toBe(true);
    expect(isKnownBrowserPackage('com.evil.webview')).toBe(false);
    expect(isKnownBrowserPackage(null)).toBe(false);
  });
});
