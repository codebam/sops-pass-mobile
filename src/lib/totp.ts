/**
 * TOTP (RFC 6238) for otpauth:// URIs found in password entries — parity with
 * `pass otp` (pyotp defaults: SHA-1, 6 digits, 30 s).
 */
import { hmac } from '@noble/hashes/hmac.js';
import { sha1 } from '@noble/hashes/legacy.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { base32 } from '@scure/base';

export interface OtpauthParams {
  secret: string;
  digits: number;
  period: number;
  algorithm: 'SHA1' | 'SHA256' | 'SHA512';
  label: string;
  issuer?: string;
}

export interface TotpResult {
  code: string;
  secondsRemaining: number;
  period: number;
  digits: number;
}

export class InvalidTotpSecretError extends Error {
  constructor(message = 'Invalid base32 TOTP secret') {
    super(message);
    this.name = 'InvalidTotpSecretError';
  }
}

/** Find the first otpauth:// line in a (multi-line) password entry value (case-insensitive). */
export function findOtpauthUri(value: string): string | null {
  for (const line of value.split(/\r?\n/)) {
    const t = line.trim();
    if (/^otpauth:\/\//i.test(t)) return t;
  }
  return null;
}

function safeDecodeURIComponent(value: string): string | null {
  try {
    return decodeURIComponent(value);
  } catch {
    return null;
  }
}

function tryDecodeBase32(secret: string): Uint8Array | null {
  const clean = secret.replace(/=+$/, '');
  if (!clean || !/^[A-Z2-7]+$/.test(clean)) return null;
  const rem = clean.length % 8;
  if (rem === 1 || rem === 3 || rem === 6) return null;
  const expectedPad = (8 - rem) % 8;
  const actualPad = secret.length - clean.length;
  if (actualPad !== 0 && actualPad !== expectedPad) return null;
  try {
    const key = base32.decode(clean + '='.repeat(expectedPad));
    return key.length > 0 ? key : null;
  } catch {
    return null;
  }
}

function normalizeAlgorithm(raw: string | undefined): OtpauthParams['algorithm'] | null {
  if (raw === undefined) return 'SHA1';
  const norm = raw.trim().toUpperCase();
  if (norm === 'SHA1' || norm === 'SHA-1') return 'SHA1';
  if (norm === 'SHA256' || norm === 'SHA-256') return 'SHA256';
  if (norm === 'SHA512' || norm === 'SHA-512') return 'SHA512';
  return null;
}

/**
 * Parse an otpauth://totp/... URI (manual parsing — URL is unreliable in Hermes).
 * Never throws: returns `null` on malformed URI encoding, invalid base32 secrets,
 * or unsupported algorithm/digits/period parameters.
 */
export function parseOtpauth(uri: string): OtpauthParams | null {
  const m = /^otpauth:\/\/(totp|hotp)\/([^?]*)\??(.*)$/i.exec(uri.trim());
  if (!m) return null;
  if (m[1].toLowerCase() !== 'totp') return null;
  const label = safeDecodeURIComponent(m[2] || '');
  if (label === null) return null;
  const params = new Map<string, string>();
  for (const pair of m[3].split('&')) {
    if (!pair) continue;
    const eq = pair.indexOf('=');
    if (eq < 0) continue;
    const key = safeDecodeURIComponent(pair.slice(0, eq));
    const value = safeDecodeURIComponent(pair.slice(eq + 1));
    if (key === null || value === null) return null;
    params.set(key.toLowerCase(), value);
  }
  const secret = (params.get('secret') ?? '').replace(/[\s-]/g, '').toUpperCase();
  if (!tryDecodeBase32(secret)) return null;

  const digitsParam = params.get('digits');
  let digits = 6;
  if (digitsParam !== undefined) {
    if (!/^\d+$/.test(digitsParam)) return null;
    digits = Number(digitsParam);
    if (!Number.isSafeInteger(digits) || digits < 6 || digits > 10) return null;
  }

  const periodParam = params.get('period');
  let period = 30;
  if (periodParam !== undefined) {
    if (!/^\d+$/.test(periodParam)) return null;
    period = Number(periodParam);
    if (!Number.isSafeInteger(period) || period <= 0) return null;
  }

  const algorithm = normalizeAlgorithm(params.get('algorithm'));
  if (!algorithm) return null;

  const issuer = params.get('issuer') ?? undefined;
  const display = issuer && label.includes(':') ? label.split(':').slice(1).join(':').trim() || label : label;
  return {
    secret,
    digits,
    period,
    algorithm,
    label: display,
    issuer,
  };
}

function base32Decode(secret: string): Uint8Array {
  const key = tryDecodeBase32(secret);
  if (!key) throw new InvalidTotpSecretError();
  return key;
}

export function hotp(key: Uint8Array, counter: number, digits: number, algorithm: OtpauthParams['algorithm']): string {
  const msg = new Uint8Array(8);
  let c = counter;
  for (let i = 7; i >= 0; i--) {
    msg[i] = c & 0xff;
    c = Math.floor(c / 256);
  }
  const hashFn = algorithm === 'SHA256' ? sha256 : algorithm === 'SHA512' ? sha512 : sha1;
  const mac = hmac(hashFn, key, msg);
  const offset = mac[mac.length - 1] & 0x0f;
  const bin =
    ((mac[offset] & 0x7f) * 2 ** 24) + (mac[offset + 1] << 16) + (mac[offset + 2] << 8) + mac[offset + 3];
  const mod = 10 ** digits;
  return String(bin % mod).padStart(digits, '0');
}

/**
 * Compute a TOTP code and countdown for `params`.
 * Guaranteed not to throw for params produced by `parseOtpauth`; throws
 * `InvalidTotpSecretError` if called directly with an invalid base32 secret.
 */
export function totp(params: OtpauthParams, nowMs: number = Date.now()): TotpResult {
  const key = base32Decode(params.secret);
  const step = Math.floor(nowMs / 1000 / params.period);
  const code = hotp(key, step, params.digits, params.algorithm);
  const elapsed = ((Math.floor(nowMs / 1000) % params.period) + params.period) % params.period;
  const secondsRemaining = params.period - elapsed;
  return { code, secondsRemaining, period: params.period, digits: params.digits };
}
