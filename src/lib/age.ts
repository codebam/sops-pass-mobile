/**
 * On-device age key handling — pure JS (@noble/@scure), no WebCrypto.
 *
 * Supports both:
 *   - Post-quantum hybrid ML-KEM-768 + X25519 (`AGE-SECRET-KEY-PQ-1...` / `age1pq1...`),
 *     following the age v1.3+ `mlkem768x25519` HPKE Base mode spec
 *     (KEM=0x647a MLKEM768-X25519, KDF=0x0001 HKDF-SHA256, AEAD=0x0003 ChaCha20Poly1305,
 *     info="age-encryption.org/mlkem768x25519").
 *   - Classical X25519 (`AGE-SECRET-KEY-1...` / `age1...`), kept for backward
 *     compatibility and zero-downtime migration from existing installations.
 *
 * Why pure JS instead of age-encryption's built-in helpers? Expo/Hermes lacks
 * `crypto.subtle`, and age-encryption 0.3.x does not yet ship mlkem768x25519.
 * Using @noble/curves + @noble/post-quantum + @noble/hashes + @noble/ciphers
 * keeps the entire crypto path pure JS with zero native modules.
 */
import { bech32, base64nopad } from '@scure/base';
import { x25519 } from '@noble/curves/ed25519.js';
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { expand, extract, hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { randomBytes } from '@noble/hashes/utils.js';
import type { Decrypter, Encrypter, Identity, Recipient, Stanza } from 'age-encryption';
import { utf8Encode } from './utf8';

export interface AgeKeyPair {
  /** AGE-SECRET-KEY-PQ-1... (or AGE-SECRET-KEY-1...) — secret, kept in secure storage. */
  identity: string;
  /** age1pq1... (or age1...) — public recipient shared with sops (.sops.yaml + `sops updatekeys`). */
  recipient: string;
}

const BECH32_PQ_LIMIT = 4096;
const X25519_LABEL = /* @__PURE__ */ (() => utf8Encode('age-encryption.org/v1/X25519'))();
const HPKE_VERSION = /* @__PURE__ */ (() => utf8Encode('HPKE-v1'))();
const HPKE_PQ_INFO = /* @__PURE__ */ (() => utf8Encode('age-encryption.org/mlkem768x25519'))();
const HPKE_PQ_SUITE_ID = /* @__PURE__ */ (() => {
  const prefix = utf8Encode('HPKE');
  const out = new Uint8Array(prefix.length + 6);
  out.set(prefix, 0);
  // KEM = 0x647a (MLKEM768-X25519), KDF = 0x0001 (HKDF-SHA256), AEAD = 0x0003 (ChaCha20Poly1305)
  out.set([0x64, 0x7a, 0x00, 0x01, 0x00, 0x03], prefix.length);
  return out;
})();

function concatBytes(...arrs: Uint8Array[]): Uint8Array {
  let len = 0;
  for (const a of arrs) len += a.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const a of arrs) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

function hpkeLabeledExtract(salt: Uint8Array, label: string, ikm: Uint8Array): Uint8Array {
  return extract(sha256, concatBytes(HPKE_VERSION, HPKE_PQ_SUITE_ID, utf8Encode(label), ikm), salt);
}

function hpkeLabeledExpand(prk: Uint8Array, label: string, info: Uint8Array, length: number): Uint8Array {
  const lenBytes = new Uint8Array([(length >> 8) & 0xff, length & 0xff]);
  return expand(sha256, prk, concatBytes(lenBytes, HPKE_VERSION, HPKE_PQ_SUITE_ID, utf8Encode(label), info), length);
}

function hpkeKeySchedule(sharedSecret: Uint8Array): { key: Uint8Array; baseNonce: Uint8Array } {
  const empty = new Uint8Array(0);
  const pskIdHash = hpkeLabeledExtract(empty, 'psk_id_hash', empty);
  const infoHash = hpkeLabeledExtract(empty, 'info_hash', HPKE_PQ_INFO);
  const ksContext = concatBytes(new Uint8Array([0]), pskIdHash, infoHash);
  const secret = hpkeLabeledExtract(sharedSecret, 'secret', empty);
  try {
    return {
      key: hpkeLabeledExpand(secret, 'key', ksContext, 32),
      baseNonce: hpkeLabeledExpand(secret, 'base_nonce', ksContext, 12),
    };
  } finally {
    secret.fill(0);
  }
}

export function isPqIdentity(raw: string): boolean {
  return raw.trim().toUpperCase().startsWith('AGE-SECRET-KEY-PQ-1');
}

export function isPqRecipient(raw: string): boolean {
  return raw.trim().toLowerCase().startsWith('age1pq1');
}

interface DecodedIdentity {
  kind: 'pq' | 'x25519';
  bytes: Uint8Array;
}

/** Decode an `AGE-SECRET-KEY-PQ-1...` or `AGE-SECRET-KEY-1...` string to its 32-byte key/seed. */
function decodeIdentity(raw: unknown): DecodedIdentity {
  if (typeof raw !== 'string') {
    throw new Error('invalid age identity (expected AGE-SECRET-KEY-PQ-1... or AGE-SECRET-KEY-1...)');
  }
  const trimmed = raw.trim();
  const upper = trimmed.toUpperCase();
  if (upper.startsWith('AGE-SECRET-KEY-PQ-1')) {
    let res: { prefix: string; words: number[] };
    let bytes: Uint8Array;
    try {
      res = bech32.decode(trimmed as `${string}1${string}`, BECH32_PQ_LIMIT);
      bytes = Uint8Array.from(bech32.fromWords(res.words));
    } catch {
      throw new Error('invalid age PQ identity (expected AGE-SECRET-KEY-PQ-1...)');
    }
    if (res.prefix.toUpperCase() !== 'AGE-SECRET-KEY-PQ-' || bytes.length !== 32) {
      throw new Error('invalid age PQ identity (expected AGE-SECRET-KEY-PQ-1...)');
    }
    return { kind: 'pq', bytes };
  }

  let res: { prefix: string; bytes: Uint8Array };
  try {
    res = bech32.decodeToBytes(trimmed);
  } catch {
    throw new Error('invalid age identity (expected AGE-SECRET-KEY-PQ-1... or AGE-SECRET-KEY-1...)');
  }
  if (
    !upper.startsWith('AGE-SECRET-KEY-1') ||
    res.prefix.toUpperCase() !== 'AGE-SECRET-KEY-' ||
    res.bytes.length !== 32
  ) {
    throw new Error('invalid age identity (expected AGE-SECRET-KEY-PQ-1... or AGE-SECRET-KEY-1...)');
  }
  return { kind: 'x25519', bytes: Uint8Array.from(res.bytes) };
}

/** Generate a fresh post-quantum hybrid age (ML-KEM-768 + X25519) identity on-device. */
export async function generateAgeKeyPair(): Promise<AgeKeyPair> {
  const seed = randomBytes(32);
  let kp: { publicKey: Uint8Array; secretKey: Uint8Array } | null = null;
  try {
    kp = ml_kem768_x25519.keygen(seed);
    return {
      identity: bech32.encode('AGE-SECRET-KEY-PQ-', bech32.toWords(seed), BECH32_PQ_LIMIT).toUpperCase(),
      recipient: bech32.encode('age1pq', bech32.toWords(kp.publicKey), BECH32_PQ_LIMIT),
    };
  } finally {
    seed.fill(0);
    kp?.secretKey.fill(0);
  }
}

/** Generate a classical X25519 age keypair (retained for compatibility tests). */
export async function generateClassicalAgeKeyPair(): Promise<AgeKeyPair> {
  const scalar = randomBytes(32);
  try {
    return {
      identity: bech32.encodeFromBytes('AGE-SECRET-KEY-', scalar).toUpperCase(),
      recipient: bech32.encodeFromBytes('age', x25519.scalarMultBase(scalar)),
    };
  } finally {
    scalar.fill(0);
  }
}

/** Derive the public recipient for an identity string (throws on malformed input). */
export async function recipientForIdentity(identity: string): Promise<string> {
  const decoded = decodeIdentity(identity);
  let kp: { publicKey: Uint8Array; secretKey: Uint8Array } | null = null;
  try {
    if (decoded.kind === 'pq') {
      kp = ml_kem768_x25519.keygen(decoded.bytes);
      return bech32.encode('age1pq', bech32.toWords(kp.publicKey), BECH32_PQ_LIMIT);
    }
    return bech32.encodeFromBytes('age', x25519.scalarMultBase(decoded.bytes));
  } finally {
    decoded.bytes.fill(0);
    kp?.secretKey.fill(0);
  }
}

// Bech32 data charset (excludes 1, b, i, o) and the exact encoded data lengths
// emitted by this module:
//   - 32-byte seed / X25519 public key -> ceil(256/5) = 52 words + 6 checksum = 58
//   - 1216-byte ML-KEM-768 + X25519 public key -> ceil(9728/5) = 1946 words + 6 checksum = 1952
const BECH32_CHARSET_LOWER = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32_CHARSET_UPPER = 'QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L';
const BECH32_32B_DATA_LENGTH = 58;
const BECH32_1216B_DATA_LENGTH = 1952;
const AGE_IDENTITY_RE = new RegExp(
  `^\\s*AGE-SECRET-KEY-(?:PQ-)?1[${BECH32_CHARSET_UPPER}]{${BECH32_32B_DATA_LENGTH}}\\s*$`,
);
const AGE_RECIPIENT_RE = new RegExp(
  `^\\s*(?:age1pq1[${BECH32_CHARSET_LOWER}]{${BECH32_1216B_DATA_LENGTH}}|age1[${BECH32_CHARSET_LOWER}]{${BECH32_32B_DATA_LENGTH}})\\s*$`,
);

export function looksLikeAgeIdentity(s: string): boolean {
  return AGE_IDENTITY_RE.test(s);
}

export function looksLikeAgeRecipient(s: string): boolean {
  return AGE_RECIPIENT_RE.test(s);
}

export interface PreparedAgeIdentity {
  /** Public recipient string derived once from the identity. */
  recipient: string;
  /** Reusable pure-JS age `Identity` backed by the derived keypair/scalar. */
  identity: Identity;
  /** Zeroes held secret key material. */
  dispose(): void;
}

/**
 * Derive an identity's recipient and reusable pure-JS `Identity` once, so callers
 * iterating across multiple stanzas avoid repeating `ml_kem768_x25519.keygen`.
 * Call `dispose()` in a `finally` block when done to zero secret key material.
 */
export function prepareAgeIdentity(rawIdentity: string): PreparedAgeIdentity {
  const decoded = decodeIdentity(rawIdentity);
  if (decoded.kind === 'pq') {
    let kp: { publicKey: Uint8Array; secretKey: Uint8Array };
    try {
      kp = ml_kem768_x25519.keygen(decoded.bytes);
    } finally {
      decoded.bytes.fill(0);
    }
    const recipient = bech32.encode('age1pq', bech32.toWords(kp.publicKey), BECH32_PQ_LIMIT);
    return {
      recipient,
      identity: {
        unwrapFileKey(stanzas: Stanza[]): Uint8Array | null {
          for (const s of stanzas) {
            if (s.args.length < 1 || s.args[0] !== 'mlkem768x25519') continue;
            if (s.args.length !== 2) throw new Error('invalid mlkem768x25519 stanza');
            const enc = base64nopad.decode(s.args[1]);
            if (enc.length !== 1120) throw new Error('invalid mlkem768x25519 stanza');
            if (s.body.length !== 32) throw new Error('invalid stanza');
            const sharedSecret = ml_kem768_x25519.decapsulate(enc, kp.secretKey);
            let key: Uint8Array | null = null;
            let baseNonce: Uint8Array | null = null;
            try {
              const sched = hpkeKeySchedule(sharedSecret);
              key = sched.key;
              baseNonce = sched.baseNonce;
              return chacha20poly1305(key, baseNonce).decrypt(s.body);
            } catch {
              /* not our stanza (different recipient) — try the next one */
            } finally {
              sharedSecret.fill(0);
              key?.fill(0);
              baseNonce?.fill(0);
            }
          }
          return null;
        },
      },
      dispose() {
        kp.secretKey.fill(0);
      },
    };
  }

  const scalar = decoded.bytes;
  let pubKey: Uint8Array;
  try {
    pubKey = x25519.scalarMultBase(scalar);
  } catch (e) {
    scalar.fill(0);
    throw e;
  }
  const recipient = bech32.encodeFromBytes('age', pubKey);
  return {
    recipient,
    identity: {
      unwrapFileKey(stanzas: Stanza[]): Uint8Array | null {
        for (const s of stanzas) {
          if (s.args.length < 1 || s.args[0] !== 'X25519') continue;
          if (s.args.length !== 2) throw new Error('invalid X25519 stanza');
          const share = base64nopad.decode(s.args[1]);
          if (share.length !== 32) throw new Error('invalid X25519 stanza');
          if (s.body.length !== 32) throw new Error('invalid stanza');
          const secret = x25519.scalarMult(scalar, share);
          const salt = new Uint8Array(64);
          salt.set(share, 0);
          salt.set(pubKey, 32);
          let key: Uint8Array | null = null;
          try {
            key = hkdf(sha256, secret, salt, X25519_LABEL, 32);
            return chacha20poly1305(key, new Uint8Array(12)).decrypt(s.body);
          } catch {
            /* not our stanza (different recipient) — try the next one */
          } finally {
            secret.fill(0);
            key?.fill(0);
          }
        }
        return null;
      },
    },
    dispose() {
      scalar.fill(0);
    },
  };
}

/**
 * A custom age `Identity` whose stanza unwrap is pure JS — supports both
 * ML-KEM-768+X25519 (`mlkem768x25519`) and classical `X25519` without WebCrypto.
 */
export function makeAgeIdentity(rawIdentity: string): Identity {
  return prepareAgeIdentity(rawIdentity).identity;
}

/**
 * Pure-JS age `Recipient` for encrypting to a PQ (`age1pq1...`) or classical
 * (`age1...`) recipient — used by the on-device self-test and round-trip tests.
 */
export function makeAgeRecipient(rawRecipient: string): Recipient {
  const trimmed = rawRecipient.trim();
  if (isPqRecipient(trimmed)) {
    const res = bech32.decode(trimmed as `${string}1${string}`, BECH32_PQ_LIMIT);
    const pubKey = Uint8Array.from(bech32.fromWords(res.words));
    if (res.prefix.toLowerCase() !== 'age1pq' || pubKey.length !== 1216) {
      throw new Error('invalid age PQ recipient (expected age1pq1...)');
    }
    return {
      wrapFileKey(fileKey: Uint8Array): Stanza[] {
        const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(pubKey);
        let key: Uint8Array | null = null;
        let baseNonce: Uint8Array | null = null;
        try {
          const sched = hpkeKeySchedule(sharedSecret);
          key = sched.key;
          baseNonce = sched.baseNonce;
          const body = chacha20poly1305(key, baseNonce).encrypt(fileKey);
          return [{ args: ['mlkem768x25519', base64nopad.encode(cipherText)], body }];
        } finally {
          sharedSecret.fill(0);
          key?.fill(0);
          baseNonce?.fill(0);
        }
      },
    };
  }

  const res = bech32.decodeToBytes(trimmed);
  if (res.prefix.toLowerCase() !== 'age' || res.bytes.length !== 32) {
    throw new Error('invalid age recipient (expected age1pq1... or age1...)');
  }
  const pubKey = Uint8Array.from(res.bytes);
  return {
    wrapFileKey(fileKey: Uint8Array): Stanza[] {
      const eph = randomBytes(32);
      let secret: Uint8Array | null = null;
      let key: Uint8Array | null = null;
      try {
        const share = x25519.scalarMultBase(eph);
        secret = x25519.scalarMult(eph, pubKey);
        const salt = new Uint8Array(64);
        salt.set(share, 0);
        salt.set(pubKey, 32);
        key = hkdf(sha256, secret, salt, X25519_LABEL, 32);
        const body = chacha20poly1305(key, new Uint8Array(12)).encrypt(fileKey);
        return [{ args: ['X25519', base64nopad.encode(share)], body }];
      } finally {
        eph.fill(0);
        secret?.fill(0);
        key?.fill(0);
      }
    },
  };
}

// ---------------------------------------------------------------------------
// Stream-safe read-out
//
// age-encryption's `Decrypter.decrypt(bytes)` finishes with
// `readAll()` = `new Uint8Array(await new Response(stream).arrayBuffer())`.
// React Native's fetch polyfill cannot consume ReadableStream bodies: it
// stringifies them, so the "decrypted" bytes become the literal ASCII text
// "[object ReadableStream]" (23 bytes) instead of the plaintext. That silently
// breaks data-key unwrapping (length check fails → misreported as
// "not a recipient") and any other read-out. Feeding a stream selects the
// library's streaming overload instead; the decrypted ReadableStream is then
// drained here with the reader API only (which RN's stream polyfill supports).
// ---------------------------------------------------------------------------

async function drainToBytes(stream: ReadableStream<Uint8Array>): Promise<Uint8Array> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value && value.length > 0) {
      chunks.push(value);
      total += value.length;
    }
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

function bytesToStream(bytes: Uint8Array): ReadableStream<Uint8Array> {
  return new ReadableStream({
    start(controller) {
      controller.enqueue(bytes);
      controller.close();
    },
  });
}

/** Decrypt without relying on `new Response(stream)` for the read-out (see above). */
export async function decryptToBytes(d: Decrypter, blob: Uint8Array): Promise<Uint8Array> {
  const out = (await d.decrypt(bytesToStream(blob))) as unknown;
  if (out instanceof Uint8Array) return out;
  const maybeStream = out as ReadableStream<Uint8Array> | null;
  if (maybeStream && typeof maybeStream.getReader === 'function') return await drainToBytes(maybeStream);
  throw new Error('age decrypt returned an unsupported result on this runtime');
}

/** Encrypt without relying on `new Response(stream)` for the read-out (see above). */
export async function encryptToBytes(e: Encrypter, plain: Uint8Array): Promise<Uint8Array> {
  const out = (await e.encrypt(bytesToStream(plain))) as unknown;
  if (out instanceof Uint8Array) return out;
  const maybeStream = out as ReadableStream<Uint8Array> | null;
  if (maybeStream && typeof maybeStream.getReader === 'function') return await drainToBytes(maybeStream);
  throw new Error('age encrypt returned an unsupported result on this runtime');
}
