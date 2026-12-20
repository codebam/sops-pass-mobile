import { describe, expect, it } from 'vitest';
import { findOtpauthUri, hotp, InvalidTotpSecretError, parseOtpauth, totp } from '../totp';
import { base32 } from '@scure/base';

// RFC 6238 Appendix B vectors.
const SECRET_SHA1_B32 = base32.encode(new TextEncoder().encode('12345678901234567890'));
const SECRET_SHA256_B32 = base32.encode(new TextEncoder().encode('12345678901234567890123456789012'));

describe('TOTP', () => {
  it('matches RFC 6238 SHA-1 vectors (8 digits)', () => {
    const cases: Array<[number, string]> = [
      [59, '94287082'],
      [1111111109, '07081804'],
      [1111111111, '14050471'],
      [1234567890, '89005924'],
      [2000000000, '69279037'],
      [20000000000, '65353130'],
    ];
    for (const [t, code] of cases) {
      const r = totp({ secret: SECRET_SHA1_B32, digits: 8, period: 30, algorithm: 'SHA1', label: '' }, t * 1000);
      expect(r.code).toBe(code);
    }
  });

  it('matches the RFC 6238 SHA-256 vector', () => {
    const r = totp({ secret: SECRET_SHA256_B32, digits: 8, period: 30, algorithm: 'SHA256', label: '' }, 59_000);
    expect(r.code).toBe('46119246');
  });

  it('defaults to pyotp-compatible 6-digit codes (pass otp parity)', () => {
    const r = totp({ secret: SECRET_SHA1_B32, digits: 6, period: 30, algorithm: 'SHA1', label: '' }, 59_000);
    expect(r.code).toBe('287082');
  });

  it('computes seconds remaining for the countdown', () => {
    const r = totp({ secret: SECRET_SHA1_B32, digits: 6, period: 30, algorithm: 'SHA1', label: '' }, 59_500);
    expect(r.secondsRemaining).toBe(1);
    const r2 = totp({ secret: SECRET_SHA1_B32, digits: 6, period: 30, algorithm: 'SHA1', label: '' }, 60_000);
    expect(r2.secondsRemaining).toBe(30);
  });

  it('hotp counter uses big-endian 8-byte counter', () => {
    const key = new TextEncoder().encode('12345678901234567890');
    expect(hotp(key, 1, 6, 'SHA1')).toBe('287082');
  });

  it('parses otpauth URIs like the ones stored by pass', () => {
    const uri = 'otpauth://totp/Acme:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Acme&period=60&digits=8';
    const p = parseOtpauth(uri);
    expect(p).not.toBeNull();
    expect(p!.secret).toBe('JBSWY3DPEHPK3PXP');
    expect(p!.digits).toBe(8);
    expect(p!.period).toBe(60);
    expect(p!.algorithm).toBe('SHA1');
    expect(p!.issuer).toBe('Acme');
    expect(p!.label).toBe('alice@example.com');
  });

  it('handles defaults and rejects non-totp URIs', () => {
    const p = parseOtpauth('otpauth://totp/example?secret=jbswy3dpehpk3pxp');
    expect(p!.secret).toBe('JBSWY3DPEHPK3PXP'); // uppercased
    expect(p!.digits).toBe(6);
    expect(p!.period).toBe(30);
    expect(parseOtpauth('https://example.com')).toBeNull();
    expect(parseOtpauth('otpauth://hotp/example?secret=AAAA')).toBeNull();
  });

  it('finds the otpauth line inside multiline entries and ignores others', () => {
    const value = 'username: alice\npassword: hunter2\notpauth://totp/X:y?secret=JBSWY3DPEHPK3PXP\n';
    expect(findOtpauthUri(value)).toBe('otpauth://totp/X:y?secret=JBSWY3DPEHPK3PXP');
    expect(findOtpauthUri('no otp here')).toBeNull();
  });

  it('finds otpauth URIs case-insensitively and requires line-start match', () => {
    const upper = 'OTPAUTH://totp/X:y?secret=JBSWY3DPEHPK3PXP';
    expect(findOtpauthUri(`password: pw\n  ${upper}  \n`)).toBe(upper);
    expect(findOtpauthUri('OtpAuth://TOTP/X:y?secret=JBSWY3DPEHPK3PXP')).toBe(
      'OtpAuth://TOTP/X:y?secret=JBSWY3DPEHPK3PXP',
    );
    expect(findOtpauthUri('https://example.com/?next=otpauth://totp/X:y?secret=JBSWY3DPEHPK3PXP')).toBeNull();
  });

  it('returns null instead of throwing on malformed percent-encoding (SPM-09)', () => {
    expect(() => parseOtpauth('otpauth://totp/bad%ZZ?secret=JBSWY3DPEHPK3PXP')).not.toThrow();
    expect(parseOtpauth('otpauth://totp/bad%ZZ?secret=JBSWY3DPEHPK3PXP')).toBeNull();
    expect(parseOtpauth('otpauth://totp/ok?secret=JBSWY3DPEHPK3PXP&issuer=%E0%A4%A')).toBeNull();
    expect(parseOtpauth('otpauth://totp/ok?bad%ZZ=1&secret=JBSWY3DPEHPK3PXP')).toBeNull();
  });

  it('validates RFC 4648 base32 secrets and normalizes totp errors (SPM-10)', () => {
    const invalid = [
      '',
      '====',
      'NOT_BASE32!',
      'A',
      'AAA',
      'AAAAAA',
      'JBSWY3DPEHPK3PX', // non-zero trailing padding bits
      'AB======', // non-zero trailing padding bits
      'JBSWY3DPEHPK3PXP=A', // internal padding
      'AA=', // wrong padding count
      'JBSWY3DPEHPK3PXP========', // full block of padding
    ];
    for (const secret of invalid) {
      expect(parseOtpauth(`otpauth://totp/ok?secret=${encodeURIComponent(secret)}`)).toBeNull();
    }

    // Valid padded, unpadded, and hyphen/space-grouped secrets work end-to-end.
    const grouped = parseOtpauth('otpauth://totp/ok?secret=jbsw-y3dp%20ehpk-3pxp');
    expect(grouped).not.toBeNull();
    expect(grouped!.secret).toBe('JBSWY3DPEHPK3PXP');
    expect(() => totp(grouped!, 59_000)).not.toThrow();

    const padded = parseOtpauth(`otpauth://totp/ok?secret=${encodeURIComponent(SECRET_SHA256_B32)}&algorithm=SHA-256&digits=8`);
    expect(padded).not.toBeNull();
    expect(totp(padded!, 59_000).code).toBe('46119246');

    expect(() =>
      totp({ secret: 'NOT_BASE32!', digits: 6, period: 30, algorithm: 'SHA1', label: '' }, 59_000),
    ).toThrow(InvalidTotpSecretError);
  });

  it('normalizes SHA-1/SHA-256/SHA-512 algorithms and rejects unsupported params (SPM-18)', () => {
    expect(parseOtpauth('otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=SHA-1')?.algorithm).toBe('SHA1');
    expect(parseOtpauth('otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=sha-1')?.algorithm).toBe('SHA1');
    expect(parseOtpauth('otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=SHA-256')?.algorithm).toBe('SHA256');
    expect(parseOtpauth('otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=sha256')?.algorithm).toBe('SHA256');
    expect(parseOtpauth('otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=SHA-512')?.algorithm).toBe('SHA512');
    expect(parseOtpauth('otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=sha-512')?.algorithm).toBe('SHA512');

    // Unsupported algorithms
    expect(parseOtpauth('otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=MD5')).toBeNull();
    expect(parseOtpauth('otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=SHA-384')).toBeNull();
    expect(parseOtpauth('otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=SHA-2-56')).toBeNull();
    expect(parseOtpauth('otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=')).toBeNull();

    // Invalid digits
    for (const d of ['0', '5', '11', '-6', '6abc', '6.5', '']) {
      expect(parseOtpauth(`otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=${encodeURIComponent(d)}`)).toBeNull();
    }

    // Invalid period
    for (const per of ['0', '-30', '30abc', '30.5', '', '999999999999999999999']) {
      expect(parseOtpauth(`otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=${encodeURIComponent(per)}`)).toBeNull();
    }
  });

  it('keeps secondsRemaining within [1, period] for negative nowMs (SPM-18)', () => {
    const params = { secret: SECRET_SHA1_B32, digits: 6, period: 30, algorithm: 'SHA1' as const, label: '' };
    const cases: Array<[number, number]> = [
      [-1, 1],
      [-500, 1],
      [-1_000, 1],
      [-29_500, 30],
      [-30_000, 30],
      [-30_500, 1],
      [-59_000, 29],
    ];
    for (const [nowMs, expected] of cases) {
      const r = totp(params, nowMs);
      expect(r.secondsRemaining).toBe(expected);
      expect(r.secondsRemaining).toBeGreaterThanOrEqual(1);
      expect(r.secondsRemaining).toBeLessThanOrEqual(params.period);
    }
  });
});
