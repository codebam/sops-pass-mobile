import { bech32 } from '@scure/base';
import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import {
  generateAgeKeyPair,
  looksLikeAgeIdentity,
  looksLikeAgeRecipient,
  prepareAgeIdentity,
  recipientForIdentity,
} from '../age';

const FIX = join(dirname(fileURLToPath(import.meta.url)), '../../../test/fixtures');
const BECH32_PQ_LIMIT = 4096;
const INVALID_IDENTITY_MESSAGE = 'invalid age identity (expected AGE-SECRET-KEY-PQ-1... or AGE-SECRET-KEY-1...)';
const INVALID_PQ_IDENTITY_MESSAGE = 'invalid age PQ identity (expected AGE-SECRET-KEY-PQ-1...)';
const CLASSICAL_BYTES = Uint8Array.from({ length: 32 }, (_, index) => index + 1);
const PQ_BYTES = Uint8Array.from({ length: 32 }, (_, index) => 255 - index);
const CLASSICAL_IDENTITY = bech32.encodeFromBytes('AGE-SECRET-KEY-', CLASSICAL_BYTES).toUpperCase();
const PQ_IDENTITY = bech32
  .encode('AGE-SECRET-KEY-PQ-', bech32.toWords(PQ_BYTES), BECH32_PQ_LIMIT)
  .toUpperCase();

function readIdentity(path: string): string {
  const txt = readFileSync(path, 'utf8');
  const line = txt
    .split('\n')
    .map((l) => l.trim())
    .find((l) => l.startsWith('AGE-SECRET-KEY-1'));
  if (!line) throw new Error(`no age identity in ${path} — run \`npm run fixtures\``);
  return line;
}

function seededRandom(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state / 0x100000000;
  };
}

function seededPositions(length: number, count: number, seed: number): number[] {
  const random = seededRandom(seed);
  return Array.from({ length: count }, () => Math.floor(random() * length));
}

function replaceAt(input: string, index: number, replacement: string): string {
  return input.slice(0, index) + replacement + input.slice(index + 1);
}

function expectedIdentityError(input: unknown): string {
  return typeof input === 'string' && input.trim().toUpperCase().startsWith('AGE-SECRET-KEY-PQ-1')
    ? INVALID_PQ_IDENTITY_MESSAGE
    : INVALID_IDENTITY_MESSAGE;
}

function expectAgeIdentityError(error: unknown, expectedMessage: string): void {
  expect(error).toBeInstanceOf(Error);
  expect(error).not.toBeInstanceOf(TypeError);
  expect(error).not.toBeInstanceOf(RangeError);
  expect((error as Error).message).toBe(expectedMessage);
}

async function expectMalformedIdentity(input: unknown): Promise<void> {
  const expectedMessage = expectedIdentityError(input);
  let prepared: ReturnType<typeof prepareAgeIdentity> | undefined;
  let prepareError: unknown;
  try {
    prepared = prepareAgeIdentity(input as string);
  } catch (error) {
    prepareError = error;
  }
  prepared?.dispose();
  expect(prepared).toBeUndefined();
  expectAgeIdentityError(prepareError, expectedMessage);

  let recipient: string | undefined;
  let recipientError: unknown;
  try {
    recipient = await recipientForIdentity(input as string);
  } catch (error) {
    recipientError = error;
  }
  expect(recipient).toBeUndefined();
  expectAgeIdentityError(recipientError, expectedMessage);
}

describe('on-device age keys', () => {
  it('generates a valid identity/recipient pair', async () => {
    const kp = await generateAgeKeyPair();
    expect(looksLikeAgeIdentity(kp.identity)).toBe(true);
    expect(looksLikeAgeRecipient(kp.recipient)).toBe(true);
    expect(await recipientForIdentity(kp.identity)).toBe(kp.recipient);
  });

  it('generates a fresh pair each time', async () => {
    const a = await generateAgeKeyPair();
    const b = await generateAgeKeyPair();
    expect(a.identity).not.toBe(b.identity);
    expect(a.recipient).not.toBe(b.recipient);
  });

  it('derives the exact recipients age-keygen published for the fixture keys', async () => {
    // Cross-check our pure-JS derivation against the real CLI's output: the
    // .pub files were produced by `age-keygen -y` in scripts/make-fixtures.sh.
    for (const name of ['a', 'b']) {
      const id = readIdentity(join(FIX, `testkey-${name}.txt`));
      const pub = readFileSync(join(FIX, `testkey-${name}.pub`), 'utf8').trim();
      expect(await recipientForIdentity(id)).toBe(pub);
    }
  });

  it('rejects malformed identity strings', async () => {
    await expect(recipientForIdentity('AGE-SECRET-KEY-1NOTAREALKEY')).rejects.toThrow();
    await expect(recipientForIdentity('hello world')).rejects.toThrow();
  });

  it('rejects a recipient used as an identity', async () => {
    const kp = await generateAgeKeyPair();
    await expect(recipientForIdentity(kp.recipient)).rejects.toThrow();
  });
});

describe('malformed age identity property cases', () => {
  it('accepts the deterministic valid controls without changing their recipients', async () => {
    for (const identity of [CLASSICAL_IDENTITY, PQ_IDENTITY]) {
      const expectedRecipient = await recipientForIdentity(identity);
      const prepared = prepareAgeIdentity(identity);
      try {
        expect(prepared.recipient).toBe(expectedRecipient);
      } finally {
        prepared.dispose();
      }
    }
  });

  it('rejects seeded truncations of classical and PQ identities', async () => {
    for (const identity of [CLASSICAL_IDENTITY, PQ_IDENTITY]) {
      const lengths = new Set([0, 1, identity.length - 2, identity.length - 1]);
      for (const position of seededPositions(identity.length, 16, 0xaced1234)) lengths.add(position);
      for (const length of lengths) await expectMalformedIdentity(identity.slice(0, length));
    }
  });

  it('rejects prefixed identities even when the suffix is a valid key', async () => {
    for (const identity of [CLASSICAL_IDENTITY, PQ_IDENTITY]) {
      for (const prefix of ['X', '0', 'AGE-SECRET-KEY-1', '\u0000']) {
        await expectMalformedIdentity(prefix + identity);
      }
      await expectMalformedIdentity(identity.slice(0, 12) + identity);
    }
  });

  it('rejects seeded mixed-case bech32 mutations', async () => {
    for (const identity of [CLASSICAL_IDENTITY, PQ_IDENTITY]) {
      const letterPositions = Array.from(identity.matchAll(/[A-Z]/g), (match) => match.index);
      const random = seededRandom(0xca5e1234);
      for (let index = 0; index < 24; index += 1) {
        const position = letterPositions[Math.floor(random() * letterPositions.length)];
        const mutated = replaceAt(identity, position, identity[position].toLowerCase());
        expect(mutated).not.toBe(identity);
        await expectMalformedIdentity(mutated);
      }
    }
  });

  it('rejects checksum-valid identities with the wrong HRP', async () => {
    const wrongHrpIdentities = [
      bech32.encodeFromBytes('AGE-SECRET-KEY-WRONG-', CLASSICAL_BYTES).toUpperCase(),
      bech32.encode('AGE-SECRET-KEY-PQ-WRONG-', bech32.toWords(PQ_BYTES), BECH32_PQ_LIMIT).toUpperCase(),
      bech32.encodeFromBytes('age', CLASSICAL_BYTES),
      bech32.encode('age1pq', bech32.toWords(PQ_BYTES), BECH32_PQ_LIMIT),
    ];
    for (const identity of wrongHrpIdentities) await expectMalformedIdentity(identity);
  });

  it('rejects seeded checksum mutations', async () => {
    for (const identity of [CLASSICAL_IDENTITY, PQ_IDENTITY]) {
      const random = seededRandom(0xc0dec0de);
      for (let index = 0; index < 18; index += 1) {
        const position = identity.length - 1 - Math.floor(random() * 6);
        const replacement = identity[position] === 'Q' ? 'P' : 'Q';
        const mutated = replaceAt(identity, position, replacement);
        expect(mutated).not.toBe(identity);
        await expectMalformedIdentity(mutated);
      }
    }
  });

  it('rejects non-string and non-string-coercible runtime inputs with age errors', async () => {
    const inputs: unknown[] = [
      undefined,
      null,
      42,
      0n,
      Symbol('identity'),
      {},
      [],
      new String(CLASSICAL_IDENTITY),
      { trim: () => CLASSICAL_IDENTITY },
      Object.create(null),
    ];
    for (const input of inputs) await expectMalformedIdentity(input);
  });

  it('rejects oversized identities at the PQ decoder limit boundary and beyond', async () => {
    const pqPrefix = 'AGE-SECRET-KEY-PQ-1';
    for (const length of [BECH32_PQ_LIMIT - 1, BECH32_PQ_LIMIT, BECH32_PQ_LIMIT + 1]) {
      await expectMalformedIdentity(pqPrefix.padEnd(length, 'Q'));
    }
    await expectMalformedIdentity(CLASSICAL_IDENTITY + 'Q'.repeat(BECH32_PQ_LIMIT + 1));
    await expectMalformedIdentity(PQ_IDENTITY + 'Q'.repeat(BECH32_PQ_LIMIT + 1));
  });

  it('rejects PQ identities at valid-length ±1 character and 32-byte payload ±1 byte', async () => {
    const boundaryIdentities = [
      PQ_IDENTITY.slice(0, -1),
      PQ_IDENTITY + 'Q',
      bech32.encode('AGE-SECRET-KEY-PQ-', bech32.toWords(PQ_BYTES.slice(0, 31)), BECH32_PQ_LIMIT).toUpperCase(),
      bech32
        .encode(
          'AGE-SECRET-KEY-PQ-',
          bech32.toWords(Uint8Array.from([...PQ_BYTES, 0x42])),
          BECH32_PQ_LIMIT,
        )
        .toUpperCase(),
    ];
    for (const identity of boundaryIdentities) await expectMalformedIdentity(identity);
  });

  it('rejects checksum-valid PQ words with non-zero conversion padding', async () => {
    const decoded = bech32.decode(PQ_IDENTITY as `${string}1${string}`, BECH32_PQ_LIMIT);
    const words = [...decoded.words];
    words[words.length - 1] ^= 1;
    const nonCanonical = bech32.encode(decoded.prefix, words, BECH32_PQ_LIMIT).toUpperCase();
    expect(nonCanonical).not.toBe(PQ_IDENTITY);
    await expectMalformedIdentity(nonCanonical);
  });

  it('rejects seeded embedded whitespace and newlines without rejecting surrounding whitespace', async () => {
    for (const identity of [CLASSICAL_IDENTITY, PQ_IDENTITY]) {
      expect(await recipientForIdentity(` \t${identity}\r\n`)).toBe(await recipientForIdentity(identity));
      const random = seededRandom(0x5ace1234);
      const whitespace = [' ', '\n', '\r', '\t'];
      for (let index = 0; index < 16; index += 1) {
        const position = 1 + Math.floor(random() * (identity.length - 1));
        const character = whitespace[index % whitespace.length];
        const mutated = identity.slice(0, position) + character + identity.slice(position);
        await expectMalformedIdentity(mutated);
      }
    }
  });

  it('rejects empty and whitespace-only identities', async () => {
    for (const identity of ['', ' ', '\t', '\n', '\r\n', ' \t\r\n ']) {
      await expectMalformedIdentity(identity);
    }
  });
});
