/**
 * Pure-TypeScript SOPS (v3, YAML store, AES256_GCM + age) encryption & decryption.
 *
 * Ported faithfully from getsops/sops v3.13.3:
 *   - aes/cipher.go          (ENC[...] value format, AES-256-GCM, 32-byte nonce)
 *   - sops.go                (Tree.Encrypt / Tree.Decrypt walk, MAC = SHA-512 over plaintext leaf values)
 *   - decrypt/decrypt.go     (MAC verification: stored MAC AES-GCM'd with AAD = RFC3339 lastmodified)
 *   - stores/*, age source   (metadata shape: sops.age[] / sops.key_groups[] with armored age data keys)
 *
 * Runs in Expo Go / Hermes: only @noble + @scure + `yaml` — no WebCrypto, no native modules.
 */
import * as age from 'age-encryption';
import { gcm } from '@noble/ciphers/aes.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { bytesToHex, randomBytes } from '@noble/hashes/utils.js';
import { base64 } from '@scure/base';
import { parse as parseYaml, Scalar, stringify as stringifyYaml } from 'yaml';
import {
  decryptToBytes,
  encryptToBytes,
  makeAgeRecipient,
  prepareAgeIdentity,
  type PreparedAgeIdentity,
} from './age';
import { utf8Decode, utf8Encode } from './utf8';

export class SopsError extends Error {
  constructor(message: string) {
    super(message);
    this.name = new.target.name;
  }
}
/** The file's sops metadata does not contain a stanza that this identity can unwrap. */
export class NoMatchingIdentityError extends SopsError {}
/** GCM-authenticated values or the file MAC failed verification (tampering/corruption). */
export class SopsIntegrityError extends SopsError {}
/** The input is not a well-formed sops document this decryptor understands. */
export class SopsFormatError extends SopsError {}

/** sops' "mac_only_encrypted" MAC initialization: sha256("sops"). Asserted in tests. */
export const MAC_ONLY_ENCRYPTED_INIT = new Uint8Array([
  0x8a, 0x3f, 0xd2, 0xad, 0x54, 0xce, 0x66, 0x52, 0x7b, 0x10, 0x34, 0xf3, 0xd1, 0x47, 0xbe, 0x0b, 0x0b, 0x97, 0x5b,
  0x3b, 0xf4, 0x4f, 0x72, 0xc6, 0xfd, 0xad, 0xec, 0x81, 0x76, 0xf2, 0x7d, 0x69,
]);

// Same regex as sops aes/cipher.go: ^ENC\[AES256\_GCM,data:(.+),iv:(.+),tag:(.+),type:(.+)\]
const ENC_RE = /^ENC\[AES256_GCM,data:(.+),iv:(.+),tag:(.+),type:(.+)\]$/;

export interface SopsAgeStanza {
  recipient?: string;
  enc: string;
}
export interface SopsMetadata {
  lastmodified?: unknown;
  mac?: unknown;
  mac_only_encrypted?: unknown;
  unencrypted_suffix?: unknown;
  encrypted_suffix?: unknown;
  unencrypted_regex?: unknown;
  encrypted_regex?: unknown;
  version?: unknown;
  age?: SopsAgeStanza[];
  key_groups?: Array<{ age?: SopsAgeStanza[] }>;
  shamir_threshold?: unknown;
  [key: string]: unknown;
}

export interface DecryptSopsOptions {
  /**
   * Test-only opt-in to allow documents with a missing, empty, or non-string `sops.mac`.
   * Production callers must leave this unset so decryption fails closed with `SopsIntegrityError`.
   */
  allowMissingMac?: boolean;
}

export interface DecryptedSops {
  /** The decrypted data tree (top-level `sops` metadata key removed). */
  data: Record<string, unknown>;
  metadata: SopsMetadata;
  /** True when the file's stored MAC verified (false only under explicit `allowMissingMac`). */
  macVerified: boolean;
  /** Which recipient string unwrapped the data key (primary vs fallback during key migration). */
  usedRecipient?: string;
}

// ---------------------------------------------------------------------------
// small helpers
// ---------------------------------------------------------------------------

function utf8(s: string): Uint8Array {
  return utf8Encode(s);
}
function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}
function hexUpper(b: Uint8Array): string {
  let s = '';
  for (const x of b) s += x.toString(16).padStart(2, '0').toUpperCase();
  return s;
}

/** Deep-convert yaml Maps/arrays into plain JS for UI consumption. Byte arrays pass through. */
export function toPlain(v: unknown): unknown {
  if (v instanceof Map) {
    const o: Record<string, unknown> = {};
    for (const [k, val] of v) o[String(k)] = toPlain(val);
    return o;
  }
  if (Array.isArray(v)) return v.map(toPlain);
  return v;
}

// ---------------------------------------------------------------------------
// sops value decryption (aes/cipher.go)
// ---------------------------------------------------------------------------

interface DecryptedLeaf {
  value: unknown;
  /** Exact raw plaintext bytes for numeric datatypes to avoid JS float/int precision drift in MAC hashing. */
  rawMacBytes?: Uint8Array;
}

function decryptValueInternal(ciphertext: string, key: Uint8Array, additionalData: string): DecryptedLeaf {
  if (ciphertext === '') return { value: '' }; // sops' isEmpty() path
  const m = ENC_RE.exec(ciphertext);
  if (!m) {
    throw new SopsFormatError(`value does not match sops' data format: ${ciphertext.slice(0, 24)}...`);
  }
  const data = base64.decode(m[1]);
  const iv = base64.decode(m[2]);
  const tag = base64.decode(m[3]);
  const datatype = m[4];
  let decryptedBytes: Uint8Array;
  try {
    decryptedBytes = gcm(key, iv, utf8(additionalData)).decrypt(concatBytes(data, tag));
  } catch {
    throw new SopsIntegrityError(`could not decrypt with AES_GCM (${datatype} value, tag mismatch)`);
  }
  switch (datatype) {
    case 'str':
      return { value: utf8Decode(decryptedBytes) };
    case 'bytes':
      return { value: decryptedBytes };
    case 'int': {
      const s = utf8Decode(decryptedBytes);
      if (!/^-?\d+$/.test(s)) throw new SopsFormatError(`invalid int value: ${s}`);
      const n = Number(s);
      return { value: Number.isSafeInteger(n) ? n : BigInt(s), rawMacBytes: decryptedBytes };
    }
    case 'float': {
      const s = utf8Decode(decryptedBytes);
      return { value: parseFloat(s), rawMacBytes: decryptedBytes };
    }
    case 'bool': {
      // Go strconv.ParseBool accepts these
      const s = utf8Decode(decryptedBytes);
      if (['1', 't', 'T', 'TRUE', 'true', 'True'].includes(s)) return { value: true };
      if (['0', 'f', 'F', 'FALSE', 'false', 'False'].includes(s)) return { value: false };
      throw new SopsFormatError(`invalid bool value: ${s}`);
    }
    case 'time':
      return { value: utf8Decode(decryptedBytes) };
    case 'comment':
      return { value: utf8Decode(decryptedBytes) };
    default:
      throw new SopsFormatError(`unknown datatype: ${datatype}`);
  }
}

/**
 * Decrypt one sops-format value (`ENC[AES256_GCM,...]`) or an empty string.
 * `additionalData` is the sops AAD: the ":"-joined key path with a trailing ":".
 */
export function decryptValue(ciphertext: string, key: Uint8Array, additionalData: string): unknown {
  return decryptValueInternal(ciphertext, key, additionalData).value;
}

const SOPS_NONCE_SIZE = 32; // matches getsops/sops aes/cipher.go default nonceSize

/**
 * Encrypt one leaf value into SOPS `ENC[AES256_GCM,...]` format (or `""` for an empty string).
 * `additionalData` is the sops AAD: the ":"-joined key path with a trailing ":" (or RFC3339 lastmodified for MAC).
 */
export function encryptValue(value: unknown, key: Uint8Array, additionalData: string): string {
  if (key.length !== 32) {
    throw new SopsFormatError(`unexpected data key length ${key.length} (expected 32)`);
  }
  if (value === '') return ''; // sops' isEmpty() path

  let datatype: string;
  let plainBytes: Uint8Array;
  if (typeof value === 'string') {
    datatype = 'str';
    plainBytes = utf8(value);
  } else if (value instanceof Uint8Array) {
    if (value.length === 0) return '';
    datatype = 'bytes';
    plainBytes = value;
  } else if (typeof value === 'bigint') {
    datatype = 'int';
    plainBytes = utf8(value.toString(10));
  } else if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new SopsFormatError('non-finite number cannot be encrypted');
    }
    datatype = Number.isSafeInteger(value) && !Object.is(value, -0) ? 'int' : 'float';
    plainBytes = utf8(formatNumberForMac(value));
  } else if (typeof value === 'boolean') {
    datatype = 'bool';
    plainBytes = utf8(value ? 'true' : 'false');
  } else {
    throw new SopsFormatError(`unsupported value type for sops encryption: ${typeof value}`);
  }

  const iv = randomBytes(SOPS_NONCE_SIZE);
  const encrypted = gcm(key, iv, utf8(additionalData)).encrypt(plainBytes);
  const data = encrypted.subarray(0, encrypted.length - 16);
  const tag = encrypted.subarray(encrypted.length - 16);
  return `ENC[AES256_GCM,data:${base64.encode(data)},iv:${base64.encode(iv)},tag:${base64.encode(tag)},type:${datatype}]`;
}

// ---------------------------------------------------------------------------
// MAC (sops.go: Tree.Decrypt hash walk)
// ---------------------------------------------------------------------------

function metaStr(meta: SopsMetadata, field: keyof SopsMetadata): string {
  const v = meta[field];
  return typeof v === 'string' ? v : '';
}

const MAX_META_REGEX_PATTERN_LENGTH = 256;
const MAX_META_REGEX_PATH_LENGTH = 1024;
type MetaRegexCache = Map<string, RegExp>;

/** sops shouldBeEncrypted() — suffix/regex rules from metadata (subset needed for a store file). */
export function shouldBeEncrypted(path: string[], meta: SopsMetadata): boolean {
  return shouldBeEncryptedWithCache(path, meta, new Map());
}

function shouldBeEncryptedWithCache(path: string[], meta: SopsMetadata, regexCache: MetaRegexCache): boolean {
  let encrypted = true;
  const unencSuffix = metaStr(meta, 'unencrypted_suffix');
  const encSuffix = metaStr(meta, 'encrypted_suffix');
  const unencRegex = metaStr(meta, 'unencrypted_regex');
  const encRegex = metaStr(meta, 'encrypted_regex');
  if (unencSuffix) {
    for (const v of path) {
      if (v.endsWith(unencSuffix)) {
        encrypted = false;
        break;
      }
    }
  }
  if (encSuffix) {
    encrypted = false;
    for (const v of path) {
      if (v.endsWith(encSuffix)) {
        encrypted = true;
        break;
      }
    }
  }
  if (unencRegex) {
    for (const p of path) {
      const match = safeMatch(unencRegex, p, 'unencrypted_regex', regexCache);
      if (match === null) return true;
      if (match) {
        encrypted = false;
        break;
      }
    }
  }
  if (encRegex) {
    encrypted = false;
    for (const p of path) {
      const match = safeMatch(encRegex, p, 'encrypted_regex', regexCache);
      if (match === null) return true;
      if (match) {
        encrypted = true;
        break;
      }
    }
  }
  return encrypted;
}

function compileMetaRegex(pattern: string, field: string): RegExp {
  try {
    return new RegExp(pattern);
  } catch (e) {
    throw new SopsFormatError(
      `invalid ${field} regex ${JSON.stringify(pattern)}: ${e instanceof Error ? e.message : String(e)}`,
    );
  }
}

function cachedMetaRegex(pattern: string, field: string, cache: MetaRegexCache): RegExp {
  const cached = cache.get(pattern);
  if (cached) return cached;
  const compiled = compileMetaRegex(pattern, field);
  cache.set(pattern, compiled);
  return compiled;
}

interface RegexGroupState {
  hasVariableRepetition: boolean;
  hasAlternation: boolean;
}

interface RegexQuantifier {
  end: number;
  variable: boolean;
  repeated: boolean;
}

function regexQuantifierAt(pattern: string, index: number): RegexQuantifier | null {
  const c = pattern[index];
  if (c === '?') return { end: index, variable: true, repeated: false };
  if (c === '+' || c === '*') return { end: index, variable: true, repeated: true };
  if (c !== '{') return null;

  let i = index + 1;
  const minStart = i;
  while (i < pattern.length && pattern[i] >= '0' && pattern[i] <= '9') i++;
  if (i === minStart) return null;
  const min = Number(pattern.slice(minStart, i));
  if (pattern[i] === '}') return { end: i, variable: false, repeated: min > 1 };
  if (pattern[i] !== ',') return null;

  i++;
  if (pattern[i] === '}') return { end: i, variable: true, repeated: true };
  const maxStart = i;
  while (i < pattern.length && pattern[i] >= '0' && pattern[i] <= '9') i++;
  if (i === maxStart || pattern[i] !== '}') return null;
  const max = Number(pattern.slice(maxStart, i));
  return { end: i, variable: min !== max, repeated: max > 1 };
}

/**
 * Native JS regexes cannot be interrupted on Hermes. Conservatively reject repeated groups with
 * nested variable repetition or alternation before they can trigger exponential backtracking.
 */
function hasPathologicalRepetition(pattern: string): boolean {
  const stack: RegexGroupState[] = [{ hasVariableRepetition: false, hasAlternation: false }];
  let inCharacterClass = false;
  let escaped = false;
  let lastClosedGroup: RegexGroupState | null = null;

  for (let i = 0; i < pattern.length; i++) {
    const c = pattern[i];
    if (escaped) {
      escaped = false;
      lastClosedGroup = null;
      continue;
    }
    if (c === '\\') {
      escaped = true;
      lastClosedGroup = null;
      continue;
    }
    if (inCharacterClass) {
      if (c === ']') inCharacterClass = false;
      lastClosedGroup = null;
      continue;
    }
    if (c === '[') {
      inCharacterClass = true;
      lastClosedGroup = null;
      continue;
    }
    if (c === '(') {
      stack.push({ hasVariableRepetition: false, hasAlternation: false });
      lastClosedGroup = null;
      continue;
    }
    if (c === ')') {
      if (stack.length > 1) {
        const closed = stack.pop()!;
        const parent = stack[stack.length - 1];
        parent.hasVariableRepetition ||= closed.hasVariableRepetition;
        parent.hasAlternation ||= closed.hasAlternation;
        lastClosedGroup = closed;
      } else {
        lastClosedGroup = null;
      }
      continue;
    }
    if (c === '|') {
      stack[stack.length - 1].hasAlternation = true;
      lastClosedGroup = null;
      continue;
    }
    // A leading '?' is group syntax (?:, ?=, ?!, ?<name>, ...), not a quantifier.
    if (c === '?' && pattern[i - 1] === '(') {
      lastClosedGroup = null;
      continue;
    }

    const quantifier = regexQuantifierAt(pattern, i);
    if (quantifier) {
      if (
        quantifier.repeated &&
        lastClosedGroup &&
        (lastClosedGroup.hasVariableRepetition || lastClosedGroup.hasAlternation)
      ) {
        return true;
      }
      if (quantifier.variable) stack[stack.length - 1].hasVariableRepetition = true;
      i = quantifier.end;
    }
    lastClosedGroup = null;
  }
  return false;
}

/** Returns null for an unsafe/uncompilable input so callers can fail closed to encryption. */
function safeMatch(pattern: string, s: string, field: string, cache: MetaRegexCache): boolean | null {
  if (
    pattern.length > MAX_META_REGEX_PATTERN_LENGTH ||
    s.length > MAX_META_REGEX_PATH_LENGTH ||
    hasPathologicalRepetition(pattern)
  ) {
    return null;
  }
  try {
    return cachedMetaRegex(pattern, field, cache).test(s);
  } catch {
    return null;
  }
}

function compileWalkMetaRegexes(meta: SopsMetadata): MetaRegexCache {
  const cache: MetaRegexCache = new Map();
  for (const field of ['unencrypted_regex', 'encrypted_regex'] as const) {
    const pattern = metaStr(meta, field);
    if (pattern && pattern.length <= MAX_META_REGEX_PATTERN_LENGTH && !hasPathologicalRepetition(pattern)) {
      cachedMetaRegex(pattern, field, cache);
    }
  }
  return cache;
}

/** Format a finite JS number without scientific notation, matching Go's strconv.FormatFloat(n, 'f', -1, 64). */
function formatNumberForMac(n: number): string {
  if (!Number.isFinite(n)) {
    throw new SopsFormatError(`non-finite number cannot be converted to MAC bytes: ${n}`);
  }
  if (Object.is(n, -0)) return '-0';
  const s = String(n);
  const expIdx = s.search(/[eE]/);
  if (expIdx === -1) return s;

  const neg = s.startsWith('-');
  const mantissa = neg ? s.slice(1, expIdx) : s.slice(0, expIdx);
  const exp = parseInt(s.slice(expIdx + 1), 10);
  const dotIdx = mantissa.indexOf('.');
  const digits = dotIdx === -1 ? mantissa : mantissa.slice(0, dotIdx) + mantissa.slice(dotIdx + 1);
  const intLen = dotIdx === -1 ? mantissa.length : dotIdx;
  const newDot = intLen + exp;

  let out: string;
  if (newDot <= 0) {
    out = '0.' + '0'.repeat(-newDot) + digits;
  } else if (newDot >= digits.length) {
    out = digits + '0'.repeat(newDot - digits.length);
  } else {
    out = digits.slice(0, newDot) + '.' + digits.slice(newDot);
  }
  return neg ? '-' + out : out;
}

/** sops sops.go ToBytes(): value -> bytes fed into the MAC hash. */
export function toMacBytes(v: unknown): Uint8Array {
  if (typeof v === 'string') return utf8(v);
  if (typeof v === 'bigint') return utf8(v.toString(10));
  if (typeof v === 'number') return utf8(formatNumberForMac(v));
  if (typeof v === 'boolean') return utf8(v ? 'True' : 'False');
  if (v instanceof Uint8Array) return v;
  throw new SopsFormatError(`cannot convert ${typeof v} to MAC bytes`);
}

/**
 * Normalize a sops `lastmodified` string the way Go does:
 * time.Parse(...).Format(time.RFC3339) — fractional seconds dropped, +00:00 rendered as Z.
 */
export function normalizeRfc3339(s: string): string {
  const m = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d+)?(Z|[+-]\d{2}:\d{2})?$/.exec(s);
  if (!m) return s;
  let off = m[3] ?? 'Z';
  if (off === '+00:00' || off === '-00:00') off = 'Z';
  return m[1] + off;
}

interface WalkCtx {
  dataKey: Uint8Array;
  meta: SopsMetadata;
  regexCache: MetaRegexCache;
  macHash: ReturnType<typeof sha512.create>;
  macOnlyEncrypted: boolean;
}

function walkValue(v: unknown, path: string[], ctx: WalkCtx): unknown {
  if (v instanceof Map) {
    const out = new Map<unknown, unknown>();
    for (const [k, val] of v) out.set(k, walkValue(val, [...path, String(k)], ctx));
    return out;
  }
  if (Array.isArray(v)) {
    // sops walkSlice does NOT append the index to the path.
    return v.map((el) => walkValue(el, path, ctx));
  }
  if (v === null || v === undefined) {
    // sops: nil values are neither encrypted nor included in the MAC.
    return null;
  }

  const encrypted = shouldBeEncryptedWithCache(path, ctx.meta, ctx.regexCache);
  let out: unknown = v;
  let rawMacBytes: Uint8Array | undefined;
  if (encrypted) {
    if (typeof v !== 'string') {
      throw new SopsFormatError(`expected encrypted value as string, but got ${typeof v} at ${path.join('/')}`);
    }
    const pathString = path.join(':') + ':';
    const leaf = decryptValueInternal(v, ctx.dataKey, pathString);
    out = leaf.value;
    rawMacBytes = leaf.rawMacBytes;
  }
  if (!ctx.macOnlyEncrypted || encrypted) {
    ctx.macHash.update(rawMacBytes ?? toMacBytes(out));
  }
  return out;
}

// ---------------------------------------------------------------------------
// age data-key unwrap
// ---------------------------------------------------------------------------

function stanzasFromMetadata(meta: SopsMetadata): SopsAgeStanza[] {
  if (Array.isArray(meta.age) && meta.age.length > 0) return meta.age;
  const groups = meta.key_groups;
  if (Array.isArray(groups) && groups.length > 0) {
    if (groups.length > 1) {
      throw new SopsFormatError('multiple sops key groups (Shamir secret sharing) are not supported by this app');
    }
    const g = groups[0];
    if (g && Array.isArray(g.age) && g.age.length > 0) return g.age;
  }
  return [];
}

/** Unwrap the 32-byte sops data key from the metadata's age stanzas using one or more identities. */
export async function unwrapDataKey(
  meta: SopsMetadata,
  identities: string | string[],
): Promise<{ dataKey: Uint8Array; usedRecipient: string }> {
  const stanzas = stanzasFromMetadata(meta);
  if (stanzas.length === 0) {
    throw new SopsFormatError('no age recipients found in sops metadata (pgp/kms-only files are not supported)');
  }
  const idList = (Array.isArray(identities) ? identities : [identities]).filter((s) => s.trim().length > 0);
  if (idList.length === 0) {
    throw new SopsFormatError('no age identity provided');
  }
  let lastErr: unknown = null;
  let primaryRecipient: string | null = null;

  for (const id of idList) {
    let prepared: PreparedAgeIdentity | null = null;
    try {
      prepared = prepareAgeIdentity(id);
      const rec = prepared.recipient;
      if (primaryRecipient === null) primaryRecipient = rec;
      // Try our own stanza first (matching recipient), then any other (covers stanza order oddities).
      const ordered = [...stanzas].sort((a, b) => Number(b.recipient === rec) - Number(a.recipient === rec));
      for (const st of ordered) {
        if (typeof st.enc !== 'string' || st.enc.length === 0) continue;
        try {
          const d = new age.Decrypter();
          d.addIdentity(prepared.identity);
          const blob = age.armor.decode(st.enc);
          const key = await decryptToBytes(d, blob);
          if (key.length !== 32) {
            key.fill(0);
            throw new SopsFormatError(`unexpected data key length ${key.length} (expected 32)`);
          }
          return { dataKey: key, usedRecipient: rec };
        } catch (e) {
          lastErr = e;
        }
      }
    } catch (e) {
      lastErr = e;
    } finally {
      prepared?.dispose();
    }
  }

  const fileRecipients = stanzas.map((s) => s.recipient).filter((r): r is string => typeof r === 'string' && r.length > 0);
  const who = primaryRecipient ?? '<invalid identity>';
  throw new NoMatchingIdentityError(
    `this device's recipient is ${who}. This file's recipients are: ${fileRecipients.join(', ')}. ` +
      `If the device key was re-generated, add the current recipient (Settings → Device key) to .sops.yaml ` +
      `and run \`sops updatekeys\`; (last error: ${lastErr instanceof Error ? lastErr.message : String(lastErr)})`,
  );
}

// ---------------------------------------------------------------------------
// full document decryption
// ---------------------------------------------------------------------------

/**
 * Decrypt a sops YAML document (the whole encrypted file contents) with one or more age identity strings.
 * Verifies the sops MAC; throws SopsIntegrityError if the MAC is missing, empty, non-string, or mismatched
 * (unless `options.allowMissingMac` is explicitly set for tests).
 */
export async function decryptSopsYaml(
  encryptedText: string,
  identities: string | string[],
  options?: DecryptSopsOptions,
): Promise<DecryptedSops> {
  const doc = parseYaml(encryptedText, { mapAsMap: true });
  if (!(doc instanceof Map)) throw new SopsFormatError('expected a YAML mapping at the document root');
  const rawMeta = doc.get('sops');
  if (!(rawMeta instanceof Map)) throw new SopsFormatError('sops metadata not found in file');
  const metadata = toPlain(rawMeta) as SopsMetadata;

  // Fail closed on invalid metadata regexes even on empty documents.
  const regexCache = compileWalkMetaRegexes(metadata);

  // Fail closed before unwrapping or decrypting any value if sops.mac is missing/empty/non-string.
  const storedMac = metadata.mac;
  const hasMac = typeof storedMac === 'string' && storedMac.trim().length > 0;
  if (!hasMac && !options?.allowMissingMac) {
    throw new SopsIntegrityError('missing or empty sops.mac — refusing to decrypt unauthenticated file');
  }

  let dataKey: Uint8Array;
  let usedRecipient: string;
  try {
    const unwrapped = await unwrapDataKey(metadata, identities);
    dataKey = unwrapped.dataKey;
    usedRecipient = unwrapped.usedRecipient;
  } catch (e) {
    if (e instanceof NoMatchingIdentityError) {
      const fp = bytesToHex(sha256(utf8Encode(encryptedText))).slice(0, 32);
      throw new NoMatchingIdentityError(`${e.message} [fetched ${encryptedText.length} chars, sha256 ${fp}]`);
    }
    throw e;
  }

  try {
    const ctx: WalkCtx = {
      dataKey,
      meta: metadata,
      regexCache,
      macHash: sha512.create(),
      macOnlyEncrypted: metadata.mac_only_encrypted === true,
    };
    if (ctx.macOnlyEncrypted) ctx.macHash.update(MAC_ONLY_ENCRYPTED_INIT);

    const decrypted = new Map<unknown, unknown>();
    for (const [k, v] of doc) {
      if (k === 'sops') continue;
      decrypted.set(k, walkValue(v, [String(k)], ctx));
    }

    let macVerified = false;
    if (hasMac) {
      const computed = hexUpper(ctx.macHash.digest());
      const aad = normalizeRfc3339(typeof metadata.lastmodified === 'string' ? metadata.lastmodified : '');
      let original: unknown;
      try {
        original = decryptValue(storedMac, dataKey, aad);
      } catch (e) {
        throw new SopsIntegrityError(
          `stored MAC could not be read (file may be tampered with or corrupted): ${e instanceof Error ? e.message : e}`,
        );
      }
      if (typeof original !== 'string' || original.toUpperCase() !== computed) {
        throw new SopsIntegrityError('MAC mismatch — the file was modified after it was encrypted');
      }
      macVerified = true;
    }

    return { data: toPlain(decrypted) as Record<string, unknown>, metadata, macVerified, usedRecipient };
  } finally {
    dataKey.fill(0);
  }
}

// ---------------------------------------------------------------------------
// full document encryption
// ---------------------------------------------------------------------------

export interface EncryptSopsOptions {
  /** Override `sops.lastmodified` (RFC3339 string or Date). Defaults to `new Date()`. */
  lastModified?: Date | string;
}

const UNSUPPORTED_MASTER_KEY_FIELDS = ['kms', 'gcp_kms', 'azure_kv', 'hc_vault', 'pgp'] as const;

function hasNonEmptyArray(obj: Record<string, unknown>, key: string): boolean {
  const v = obj[key];
  return Array.isArray(v) && v.length > 0;
}

function extractRecipients(meta: SopsMetadata): { recipients: string[]; useKeyGroups: boolean } {
  for (const field of UNSUPPORTED_MASTER_KEY_FIELDS) {
    if (hasNonEmptyArray(meta, field)) {
      throw new SopsFormatError(
        `cannot re-encrypt sops file with non-age key backend "${field}" (only age recipients are supported)`,
      );
    }
  }
  if (Array.isArray(meta.age) && meta.age.length > 0) {
    const recipients = meta.age.map((st, idx) => {
      if (!st || typeof st.recipient !== 'string' || st.recipient.trim().length === 0) {
        throw new SopsFormatError(`sops.age[${idx}] is missing a valid recipient`);
      }
      return st.recipient.trim();
    });
    return { recipients, useKeyGroups: false };
  }
  const groups = meta.key_groups;
  if (Array.isArray(groups) && groups.length > 0) {
    if (groups.length > 1) {
      throw new SopsFormatError('multiple sops key groups (Shamir secret sharing) are not supported by this app');
    }
    const g = groups[0] as Record<string, unknown> | undefined;
    if (g) {
      for (const field of UNSUPPORTED_MASTER_KEY_FIELDS) {
        if (hasNonEmptyArray(g, field)) {
          throw new SopsFormatError(
            `cannot re-encrypt sops key_groups[0] with non-age key backend "${field}" (only age recipients are supported)`,
          );
        }
      }
      if (Array.isArray(g.age) && g.age.length > 0) {
        const recipients = (g.age as SopsAgeStanza[]).map((st, idx) => {
          if (!st || typeof st.recipient !== 'string' || st.recipient.trim().length === 0) {
            throw new SopsFormatError(`sops.key_groups[0].age[${idx}] is missing a valid recipient`);
          }
          return st.recipient.trim();
        });
        return { recipients, useKeyGroups: true };
      }
    }
  }
  throw new SopsFormatError('no age recipients found in sops metadata (pgp/kms-only files are not supported)');
}

function walkEncryptValue(v: unknown, path: string[], ctx: WalkCtx): unknown {
  if (v === null || v === undefined) {
    // sops: nil values are neither encrypted nor included in the MAC.
    return null;
  }
  if (Array.isArray(v)) {
    // sops walkSlice does NOT append the index to the path.
    return v.map((el) => walkEncryptValue(el, path, ctx));
  }
  if (v instanceof Map) {
    const out = new Map<unknown, unknown>();
    for (const [k, val] of v) out.set(k, walkEncryptValue(val, [...path, String(k)], ctx));
    return out;
  }
  if (typeof v === 'object' && !(v instanceof Uint8Array)) {
    const out = new Map<string, unknown>();
    for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
      out.set(k, walkEncryptValue(val, [...path, k], ctx));
    }
    return out;
  }

  const encrypted = shouldBeEncryptedWithCache(path, ctx.meta, ctx.regexCache);
  if (!ctx.macOnlyEncrypted || encrypted) {
    ctx.macHash.update(toMacBytes(v));
  }
  if (!encrypted) return v;
  const pathString = path.join(':') + ':';
  return encryptValue(v, ctx.dataKey, pathString);
}

async function wrapDataKeyForRecipients(dataKey: Uint8Array, recipients: string[]): Promise<SopsAgeStanza[]> {
  const stanzas: SopsAgeStanza[] = [];
  for (const recipient of recipients) {
    let wrappedRecipient: age.Recipient;
    try {
      wrappedRecipient = makeAgeRecipient(recipient);
    } catch {
      throw new SopsFormatError('invalid age recipient in sops metadata');
    }
    const encrypter = new age.Encrypter();
    encrypter.addRecipient(wrappedRecipient);
    const ciphertext = await encryptToBytes(encrypter, dataKey);
    const armored = age.armor.encode(ciphertext);
    stanzas.push({ recipient, enc: armored });
  }
  return stanzas;
}

/**
 * Encrypt a plaintext data tree into a SOPS v3 YAML document using the vault's
 * existing age recipients and SOPS metadata rules (suffix/regex/mac_only_encrypted).
 * Generates a fresh 32-byte AES-256-GCM data key, wraps it to every age recipient,
 * computes and encrypts the SHA-512 MAC with RFC3339 `lastmodified` AAD, and zeroes
 * the data key before returning.
 */
export async function encryptSopsYaml(
  data: Record<string, unknown>,
  metadata: SopsMetadata,
  options?: EncryptSopsOptions,
): Promise<string> {
  if (!data || typeof data !== 'object' || Array.isArray(data) || data instanceof Uint8Array) {
    throw new SopsFormatError('expected a plain object at the document root');
  }
  if (Object.prototype.hasOwnProperty.call(data, 'sops')) {
    throw new SopsFormatError('data tree must not contain the reserved top-level "sops" key');
  }
  if (!metadata || typeof metadata !== 'object') {
    throw new SopsFormatError('sops metadata is required for encryption');
  }

  // Fail closed on invalid metadata regexes before generating keys or encrypting.
  const regexCache = compileWalkMetaRegexes(metadata);

  const { recipients, useKeyGroups } = extractRecipients(metadata);

  const lastModifiedRaw =
    options?.lastModified instanceof Date
      ? options.lastModified.toISOString()
      : typeof options?.lastModified === 'string' && options.lastModified.trim().length > 0
        ? options.lastModified.trim()
        : new Date().toISOString();
  const lastmodified = normalizeRfc3339(lastModifiedRaw);

  const dataKey = randomBytes(32);
  try {
    const ctx: WalkCtx = {
      dataKey,
      meta: metadata,
      regexCache,
      macHash: sha512.create(),
      macOnlyEncrypted: metadata.mac_only_encrypted === true,
    };
    if (ctx.macOnlyEncrypted) ctx.macHash.update(MAC_ONLY_ENCRYPTED_INIT);

    const encryptedDoc = new Map<string, unknown>();
    for (const [k, v] of Object.entries(data)) {
      encryptedDoc.set(k, walkEncryptValue(v, [k], ctx));
    }

    const macHex = hexUpper(ctx.macHash.digest());
    const encryptedMac = encryptValue(macHex, dataKey, lastmodified);
    const wrappedStanzas = await wrapDataKeyForRecipients(dataKey, recipients);

    const nextMeta: SopsMetadata = { ...metadata };
    if (useKeyGroups) {
      const firstGroup = metadata.key_groups?.[0] ?? {};
      nextMeta.key_groups = [{ ...firstGroup, age: wrappedStanzas }];
      delete nextMeta.age;
    } else {
      nextMeta.age = wrappedStanzas;
    }
    const lastModifiedScalar = new Scalar(lastmodified);
    lastModifiedScalar.type = Scalar.QUOTE_DOUBLE;
    nextMeta.lastmodified = lastModifiedScalar;
    nextMeta.mac = encryptedMac;
    if (typeof nextMeta.version !== 'string' || nextMeta.version.trim().length === 0) {
      nextMeta.version = '3.13.3';
    }

    encryptedDoc.set('sops', nextMeta);
    return stringifyYaml(encryptedDoc, { indent: 4, lineWidth: 0 });
  } finally {
    dataKey.fill(0);
  }
}
