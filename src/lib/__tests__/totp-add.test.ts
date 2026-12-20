import { describe, expect, it } from 'vitest';
import { base32 } from '@scure/base';
import {
  buildOtpauthUri,
  InvalidTotpSecretError,
  mapScannedOtpauthToEntry,
  normalizeTotpSecret,
  parseOtpauth,
  totp,
} from '../totp';
import { buildEntryPath } from '../types';

const RFC_SECRET_SHA1 = base32.encode(new TextEncoder().encode('12345678901234567890'));
const RFC_SECRET_SHA256 = base32.encode(new TextEncoder().encode('12345678901234567890123456789012'));

describe('manual TOTP URI construction & secret normalization', () => {
  it('normalizes lowercase, hyphen/space-grouped, and padded base32 secrets', () => {
    expect(normalizeTotpSecret('jbsw-y3dp ehpk-3pxp')).toBe('JBSWY3DPEHPK3PXP');
    expect(normalizeTotpSecret('  MZXW6===  ')).toBe('MZXW6');
  });

  it('throws InvalidTotpSecretError on invalid secrets without echoing the secret', () => {
    const badSecret = 'BAD_SECRET_999_DO_NOT_ECHO!';
    let caught: unknown = null;
    try {
      normalizeTotpSecret(badSecret);
    } catch (e) {
      caught = e;
    }
    expect(caught).toBeInstanceOf(InvalidTotpSecretError);
    expect((caught as Error).message).not.toContain(badSecret);

    for (const bad of ['', '   ', 'A', 'JBSWY3DPEHPK3PX', '====', '12345678']) {
      expect(() => buildOtpauthUri({ secret: bad, issuer: 'Test' })).toThrow(InvalidTotpSecretError);
    }
  });

  it('builds canonical otpauth:// URI with standard defaults and round-trips through parseOtpauth + totp', () => {
    const uri = buildOtpauthUri({
      secret: 'jbsw-y3dp ehpk-3pxp',
      issuer: 'Acme',
      account: 'alice@example.com',
    });
    expect(uri).toBe(
      'otpauth://totp/Acme:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Acme&algorithm=SHA1&digits=6&period=30',
    );

    const parsed = parseOtpauth(uri);
    expect(parsed).toEqual({
      secret: 'JBSWY3DPEHPK3PXP',
      issuer: 'Acme',
      label: 'alice@example.com',
      algorithm: 'SHA1',
      digits: 6,
      period: 30,
    });
  });

  it('builds custom SHA256/8-digit/60s URIs matching RFC 6238 vectors', () => {
    const uri = buildOtpauthUri({
      secret: RFC_SECRET_SHA256,
      issuer: 'Bank',
      account: 'ops',
      algorithm: 'SHA256',
      digits: 8,
      period: 30,
    });
    const parsed = parseOtpauth(uri);
    expect(parsed).not.toBeNull();
    expect(totp(parsed!, 59_000).code).toBe('46119246');

    const uriSha1 = buildOtpauthUri({
      secret: RFC_SECRET_SHA1,
      issuer: 'Demo',
    });
    const parsedSha1 = parseOtpauth(uriSha1);
    expect(parsedSha1).not.toBeNull();
    expect(totp(parsedSha1!, 59_000).code).toBe('287082');
  });

  it('rejects out-of-range digits, non-positive period, and unsupported algorithms', () => {
    expect(() => buildOtpauthUri({ secret: 'JBSWY3DPEHPK3PXP', digits: 5 })).toThrow(/digits/i);
    expect(() => buildOtpauthUri({ secret: 'JBSWY3DPEHPK3PXP', digits: 11 })).toThrow(/digits/i);
    expect(() => buildOtpauthUri({ secret: 'JBSWY3DPEHPK3PXP', period: 0 })).toThrow(/period/i);
    expect(() => buildOtpauthUri({ secret: 'JBSWY3DPEHPK3PXP', algorithm: 'MD5' })).toThrow(/algorithm/i);
  });

  it('combines primary and optional secondary segments via buildEntryPath', () => {
    expect(buildEntryPath('google.com')).toBe('google.com');
    expect(buildEntryPath('wordpress.com', 'codebam@riseup.net')).toBe('wordpress.com/codebam@riseup.net');
    expect(buildEntryPath('  GitHub  ', '  alice  ')).toBe('GitHub/alice');
    expect(buildEntryPath('  ', 'alice')).toBe('');
  });
});

describe('scanned QR otpauth:// -> entry mapping', () => {
  it('maps a standard issuer:account otpauth URI to preview + canonical entry', () => {
    const raw =
      'otpauth://totp/Acme:alice%40example.com?secret=jbswy3dpehpk3pxp&issuer=Acme&algorithm=SHA-256&digits=8&period=60';
    const mapped = mapScannedOtpauthToEntry(raw);
    expect(mapped).not.toBeNull();
    expect(mapped!.issuer).toBe('Acme');
    expect(mapped!.account).toBe('alice@example.com');
    expect(mapped!.algorithm).toBe('SHA256');
    expect(mapped!.digits).toBe(8);
    expect(mapped!.period).toBe(60);
    expect(mapped!.path).toBe('Acme/alice@example.com');

    // Canonical URI parses back identically and generates the exact same TOTP code as raw QR.
    const fromRaw = parseOtpauth(raw)!;
    const fromCanonical = parseOtpauth(mapped!.uri)!;
    expect(totp(fromCanonical, 1234567890_000).code).toBe(totp(fromRaw, 1234567890_000).code);
  });

  it('handles colon-delimited label without issuer param, issuer-only, account-only, and slash sanitization', () => {
    const colonOnly = mapScannedOtpauthToEntry('otpauth://totp/GitHub:alice@example.com?secret=JBSWY3DPEHPK3PXP');
    expect(colonOnly?.issuer).toBe('GitHub');
    expect(colonOnly?.account).toBe('alice@example.com');
    expect(colonOnly?.path).toBe('GitHub/alice@example.com');

    const issuerOnly = mapScannedOtpauthToEntry('otpauth://totp/GitHub?secret=JBSWY3DPEHPK3PXP&issuer=GitHub');
    expect(issuerOnly?.issuer).toBe('GitHub');
    expect(issuerOnly?.account).toBe('');
    expect(issuerOnly?.path).toBe('GitHub');

    const accountOnly = mapScannedOtpauthToEntry('otpauth://totp/alice@example.com?secret=JBSWY3DPEHPK3PXP');
    expect(accountOnly?.issuer).toBeUndefined();
    expect(accountOnly?.account).toBe('alice@example.com');
    expect(accountOnly?.path).toBe('alice@example.com');

    const withSlash = mapScannedOtpauthToEntry(
      'otpauth://totp/My%2FBank:ops%2Fadmin?secret=JBSWY3DPEHPK3PXP&issuer=My%2FBank',
    );
    expect(withSlash?.issuer).toBe('My/Bank');
    expect(withSlash?.account).toBe('ops/admin');
    expect(withSlash?.path).toBe('My-Bank/ops-admin');
  });

  it('returns null without throwing for non-otpauth, HOTP, and malformed QR payloads', () => {
    for (const invalid of [
      '',
      'https://example.com',
      'WIFI:S:MyNetwork;T:WPA;P:secret;;',
      'otpauth://hotp/Acme:alice?secret=JBSWY3DPEHPK3PXP&counter=1',
      'otpauth://totp/Acme:alice?secret=NOT_BASE32!',
      'otpauth://totp/bad%ZZ?secret=JBSWY3DPEHPK3PXP',
      'otpauth://totp/Acme:alice?secret=JBSWY3DPEHPK3PXP&algorithm=MD5',
    ]) {
      expect(mapScannedOtpauthToEntry(invalid)).toBeNull();
    }
  });
});
