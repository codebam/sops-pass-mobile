import { describe, expect, it, vi } from 'vitest';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { stringify as stringifyYaml, parse as parseYaml } from 'yaml';
import { sha256 } from '@noble/hashes/sha2.js';
import {
  decryptSopsYaml,
  MAC_ONLY_ENCRYPTED_INIT,
  NoMatchingIdentityError,
  SopsError,
  SopsFormatError,
  SopsIntegrityError,
  normalizeRfc3339,
  shouldBeEncrypted,
  toMacBytes,
} from '../sops';
import { generateAgeKeyPair, recipientForIdentity } from '../age';
import { flattenVault } from '../types';

const FIX = join(dirname(fileURLToPath(import.meta.url)), '../../../test/fixtures');

function readIdentity(path: string): string {
  const txt = readFileSync(path, 'utf8');
  const line = txt
    .split('\n')
    .map((l) => l.trim())
    .find((l) => l.startsWith('AGE-SECRET-KEY-1'));
  if (!line) throw new Error(`no age identity in ${path} — run \`npm run fixtures\``);
  return line;
}

const ID_A = readIdentity(join(FIX, 'testkey-a.txt'));
const ID_B = readIdentity(join(FIX, 'testkey-b.txt'));
const ENC = readFileSync(join(FIX, 'encrypted.yaml'), 'utf8');
const EXPECTED = parseYaml(readFileSync(join(FIX, 'expected.yaml'), 'utf8')) as Record<string, unknown>;

describe('sops v3 decryptor', () => {
  it('decrypts the multi-recipient fixture exactly like `sops -d` (using the second key)', async () => {
    const res = await decryptSopsYaml(ENC, ID_B);
    expect(res.data).toEqual(EXPECTED);
    expect(res.macVerified).toBe(true);
  });

  it('decrypts with the first key too (same file, multiple stanzas)', async () => {
    const res = await decryptSopsYaml(ENC, ID_A);
    expect(res.data).toEqual(EXPECTED);
  });

  it('handles unicode, multiline, numeric, boolean and empty values', async () => {
    const { data } = await decryptSopsYaml(ENC, ID_B);
    expect((data.unicode as any).emoji).toBe('🔐🗝️☂️');
    expect((data.unicode as any).rtl).toBe('كلمة المرور');
    expect((data.unicode as any).accents).toBe('café naïve ñoño');
    expect(data.multiline).toBe('line one\nline two\n');
    expect(data.number_int).toBe(42);
    expect(data.number_float).toBeCloseTo(3.14);
    expect(data.bool_true).toBe(true);
    expect(data.empty).toBe('');
    expect((data.nested as any)['service.com']['alice@example.com']).toBe('p@ss:with,special[chars] # and hash');
  });

  it('passes through values excluded by unencrypted_suffix', async () => {
    const { data } = await decryptSopsYaml(ENC, ID_B);
    expect(data.suffixed_unencrypted).toBe('plaintext-value');
  });

  it('verifies the mac_only_encrypted variant', async () => {
    const enc = readFileSync(join(FIX, 'maconly/encrypted.yaml'), 'utf8');
    const expected = parseYaml(readFileSync(join(FIX, 'maconly/expected.yaml'), 'utf8')) as Record<string, unknown>;
    const res = await decryptSopsYaml(enc, ID_A);
    expect(res.data).toEqual(expected);
    expect(res.macVerified).toBe(true);
    expect(res.metadata.mac_only_encrypted).toBe(true);
  });

  it('MAC init constant equals sha256("sops")', () => {
    const digest = sha256(new TextEncoder().encode('sops'));
    expect(Array.from(digest)).toEqual(Array.from(MAC_ONLY_ENCRYPTED_INIT));
  });

  it('rejects a tampered ciphertext (GCM/MAC must fail)', async () => {
    const tampered = ENC.replace(/simple: ENC\[AES256_GCM,data:([A-Za-z0-9+/])/, (_m, c: string) => {
      const flipped = c === 'A' ? 'B' : 'A';
      return `simple: ENC[AES256_GCM,data:${flipped}`;
    });
    expect(tampered).not.toBe(ENC);
    let err: unknown = null;
    try {
      await decryptSopsYaml(tampered, ID_B);
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(SopsError);
  });

  it('fails cleanly with an identity that is not a recipient', async () => {
    const kp = await generateAgeKeyPair();
    let err: unknown = null;
    try {
      await decryptSopsYaml(ENC, kp.identity);
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(NoMatchingIdentityError);
  });

  it('derives the same recipient age-keygen reports', async () => {
    const pub = readFileSync(join(FIX, 'testkey-a.pub'), 'utf8').trim();
    expect(await recipientForIdentity(ID_A)).toBe(pub);
  });

  it('rejects non-sops input', async () => {
    let err: unknown = null;
    try {
      await decryptSopsYaml('hello: world\n', ID_A);
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(SopsError);
    expect(String((err as Error).message)).toContain('sops metadata not found');
  });

  it('normalizes timestamps the way Go formats RFC3339', () => {
    expect(normalizeRfc3339('2026-09-29T01:10:28Z')).toBe('2026-09-29T01:10:28Z');
    expect(normalizeRfc3339('2026-09-29T01:10:28.123Z')).toBe('2026-09-29T01:10:28Z');
    expect(normalizeRfc3339('2026-09-29T01:10:28+00:00')).toBe('2026-09-29T01:10:28Z');
    expect(normalizeRfc3339('2026-09-29T01:10:28-04:00')).toBe('2026-09-29T01:10:28-04:00');
  });

  it('flattens into pass-style paths', async () => {
    const { data } = await decryptSopsYaml(ENC, ID_B);
    const entries = flattenVault(data);
    const otp = entries.find((e) => e.path === 'otp-sample/work');
    expect(otp).toBeDefined();
    expect(otp!.value).toContain('otpauth://');
    expect(entries.map((e) => e.path)).toContain('nested/service.com/alice@example.com');
  });

  // SPM-01: fail closed on missing/empty/non-string sops.mac
  it('rejects a document with stripped sops.mac and injected plaintext (SPM-01)', async () => {
    const doc = parseYaml(ENC) as Record<string, unknown>;
    const sops = doc.sops as Record<string, unknown>;
    delete sops.mac;
    sops.unencrypted_regex = '.*';
    doc.fake_entry = 'attacker-controlled-plaintext';
    const forged = stringifyYaml(doc);

    await expect(decryptSopsYaml(forged, ID_B)).rejects.toBeInstanceOf(SopsIntegrityError);
    // Explicit test-only opt-in still allows parsing for diagnostic/unit cases.
    const optedIn = await decryptSopsYaml(forged, ID_B, { allowMissingMac: true });
    expect(optedIn.macVerified).toBe(false);
    expect(optedIn.data.fake_entry).toBe('attacker-controlled-plaintext');
  });

  it('rejects empty, whitespace-only, and non-string sops.mac (SPM-01)', async () => {
    for (const badMac of ['', '   ', 12345, null]) {
      const doc = parseYaml(ENC) as Record<string, unknown>;
      (doc.sops as Record<string, unknown>).mac = badMac;
      await expect(decryptSopsYaml(stringifyYaml(doc), ID_B)).rejects.toBeInstanceOf(SopsIntegrityError);
    }
  });

  // SPM-08: malformed fallback identity must not block valid primary identity
  it('ignores a malformed fallback identity when a valid primary matches (SPM-08)', async () => {
    const pubB = readFileSync(join(FIX, 'testkey-b.pub'), 'utf8').trim();
    const res = await decryptSopsYaml(ENC, [ID_B, 'AGE-SECRET-KEY-1CORRUPT']);
    expect(res.macVerified).toBe(true);
    expect(res.usedRecipient).toBe(pubB);
    expect(res.data).toEqual(EXPECTED);
  });

  it('falls through a malformed primary identity to a valid fallback (SPM-08)', async () => {
    const pubA = readFileSync(join(FIX, 'testkey-a.pub'), 'utf8').trim();
    const res = await decryptSopsYaml(ENC, ['AGE-SECRET-KEY-1CORRUPT', ID_A]);
    expect(res.macVerified).toBe(true);
    expect(res.usedRecipient).toBe(pubA);
    expect(res.data).toEqual(EXPECTED);
  });

  it('throws NoMatchingIdentityError when only malformed identities are supplied (SPM-08)', async () => {
    await expect(decryptSopsYaml(ENC, ['AGE-SECRET-KEY-1CORRUPT'])).rejects.toBeInstanceOf(NoMatchingIdentityError);
  });

  // SPM-20: numeric MAC formatting/precision + invalid metadata regex fail-closed
  it('formats large/tiny/bigint numbers without scientific notation in toMacBytes (SPM-20)', () => {
    const dec = (b: Uint8Array) => new TextDecoder().decode(b);
    expect(dec(toMacBytes(1e21))).toBe('1000000000000000000000');
    expect(dec(toMacBytes(1.23e21))).toBe('1230000000000000000000');
    expect(dec(toMacBytes(-1.5e-7))).toBe('-0.00000015');
    expect(dec(toMacBytes(-0))).toBe('-0');
    expect(dec(toMacBytes(9007199254740993n))).toBe('9007199254740993');
    expect(() => toMacBytes(Number.POSITIVE_INFINITY)).toThrow(SopsFormatError);
    expect(() => toMacBytes(Number.NaN)).toThrow(SopsFormatError);
  });

  it('verifies MAC on sops-encrypted int64 > 2^53 and float 1e21 (SPM-20)', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'sops-pass-num-'));
    try {
      const pubA = readFileSync(join(FIX, 'testkey-a.pub'), 'utf8').trim();
      const plainPath = join(dir, 'plain.yaml');
      writeFileSync(plainPath, 'big_int: 9007199254740993\nbig_float: 1000000000000000000000.5\nsci_float: 1e21\n');
      const encrypted = execFileSync('sops', ['--config', '/dev/null', '-e', plainPath], {
        encoding: 'utf8',
        env: { ...process.env, SOPS_AGE_RECIPIENTS: pubA },
      });
      const res = await decryptSopsYaml(encrypted, ID_A);
      expect(res.macVerified).toBe(true);
      expect(res.data.big_int).toBe(9007199254740993n);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('fails closed on invalid unencrypted_regex or encrypted_regex (SPM-20)', async () => {
    expect(shouldBeEncrypted(['foo'], { unencrypted_regex: '[invalid' })).toBe(true);
    expect(shouldBeEncrypted(['foo'], { encrypted_regex: '(unclosed' })).toBe(true);

    for (const field of ['unencrypted_regex', 'encrypted_regex'] as const) {
      const doc = parseYaml(ENC) as Record<string, unknown>;
      (doc.sops as Record<string, unknown>)[field] = '[invalid';
      await expect(decryptSopsYaml(stringifyYaml(doc), ID_B)).rejects.toBeInstanceOf(SopsFormatError);
    }
  });

  it('preserves legitimate unencrypted_regex and encrypted_regex matching', () => {
    expect(shouldBeEncrypted(['public_key'], { unencrypted_regex: '_key$' })).toBe(false);
    expect(shouldBeEncrypted(['private'], { unencrypted_regex: '_key$' })).toBe(true);
    expect(shouldBeEncrypted(['private_secret'], { encrypted_regex: '_secret$' })).toBe(true);
    expect(shouldBeEncrypted(['public'], { encrypted_regex: '_secret$' })).toBe(false);
  });

  it.each(['unencrypted_regex', 'encrypted_regex'] as const)('fails closed on oversized %s patterns and paths', (field) => {
    expect(shouldBeEncrypted(['a'], { [field]: 'a'.repeat(257) })).toBe(true);
    expect(shouldBeEncrypted(['a'.repeat(1025)], { [field]: 'a$' })).toBe(true);
  });

  it('rejects catastrophic nested-quantifier regexes promptly and still encrypts', () => {
    const started = Date.now();
    expect(
      shouldBeEncrypted(['a'.repeat(26) + '!'], {
        unencrypted_regex: '(a+)+$',
      }),
    ).toBe(true);
    // This is deliberately generous: the old implementation takes seconds here and grows exponentially.
    expect(Date.now() - started).toBeLessThan(5_000);
  }, 15_000);

  it('compiles each distinct metadata regex once per vault walk', async () => {
    const pattern = '^does-not-match-any-leaf$';
    const doc = parseYaml(ENC) as Record<string, unknown>;
    (doc.sops as Record<string, unknown>).unencrypted_regex = pattern;
    const regExpSpy = vi.spyOn(globalThis, 'RegExp');
    try {
      const res = await decryptSopsYaml(stringifyYaml(doc), ID_B);
      expect(res.data).toEqual(EXPECTED);
      expect(res.macVerified).toBe(true);
      expect(regExpSpy.mock.calls.filter(([candidate]) => candidate === pattern)).toHaveLength(1);
    } finally {
      regExpSpy.mockRestore();
    }
  });
});
