import { describe, expect, it, vi } from 'vitest';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse as parseYaml, stringify as stringifyYaml } from 'yaml';
import {
  decryptSopsYaml,
  encryptSopsYaml,
  SopsFormatError,
  SopsIntegrityError,
  type SopsMetadata,
} from '../sops';
import { generateAgeKeyPair, generateClassicalAgeKeyPair } from '../age';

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

describe('sops v3 encryptor', () => {
  it('round-trips the multi-recipient fixture with new entries for all existing recipients', async () => {
    const original = await decryptSopsYaml(ENC, ID_B);
    const updatedTree: Record<string, unknown> = {
      ...original.data,
      'example.org': {
        'newuser@example.org': 's3cr3t-p@ssword!',
      },
      'totp-new': 'otpauth://totp/GitHub:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA1&digits=6&period=30',
    };

    const encrypted = await encryptSopsYaml(updatedTree, original.metadata);
    expect(encrypted).not.toContain('s3cr3t-p@ssword!');
    expect(encrypted).not.toContain('JBSWY3DPEHPK3PXP');
    // Unencrypted suffix rule must be honored.
    expect(encrypted).toContain('suffixed_unencrypted: plaintext-value');

    const decA = await decryptSopsYaml(encrypted, ID_A);
    expect(decA.macVerified).toBe(true);
    expect(decA.data).toEqual(updatedTree);

    const decB = await decryptSopsYaml(encrypted, ID_B);
    expect(decB.macVerified).toBe(true);
    expect(decB.data).toEqual(updatedTree);
  });

  it('round-trips post-quantum (age1pq1) and mixed PQ + classical recipients', async () => {
    const pq = await generateAgeKeyPair();
    const classical = await generateClassicalAgeKeyPair();
    const meta: SopsMetadata = {
      age: [
        { recipient: pq.recipient, enc: '' },
        { recipient: classical.recipient, enc: '' },
      ],
      unencrypted_suffix: '_unencrypted',
    };
    const tree: Record<string, unknown> = {
      'bank.example': { alice: 'correct-horse-battery-staple' },
      public_unencrypted: 'visible-tag',
      items: ['first', 'second'],
      count: 42,
      big: 9007199254740993n,
      ratio: 3.14,
      enabled: true,
      empty: '',
      nullable: null,
    };

    const encrypted = await encryptSopsYaml(tree, meta, { lastModified: '2026-12-20T05:00:00.789Z' });
    expect(encrypted).not.toContain('correct-horse-battery-staple');
    expect(encrypted).toContain('public_unencrypted: visible-tag');

    for (const id of [pq.identity, classical.identity]) {
      const dec = await decryptSopsYaml(encrypted, id);
      expect(dec.macVerified).toBe(true);
      expect(dec.data).toEqual(tree);
      expect(dec.metadata.lastmodified).toBe('2026-12-20T05:00:00Z');
    }
  });

  it('produces SOPS YAML that the real `sops -d` CLI decrypts and verifies', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'sops-pass-enc-cli-'));
    try {
      const pq = await generateAgeKeyPair();
      const keyFile = join(dir, 'key.txt');
      writeFileSync(keyFile, `${pq.identity}\n`);

      const tree: Record<string, unknown> = {
        simple: 'hunter2',
        nested: { 'service.com': { 'alice@example.com': 'p@ss:with,special[chars] # hash' } },
        unicode: { emoji: '🔐🗝️☂️', accents: 'café naïve' },
        multiline: 'line one\nline two\n',
        empty: '',
        public_unencrypted: 'plain-ok',
        number_int: 42,
        number_float: 3.14,
        bool_true: true,
      };
      const meta: SopsMetadata = {
        age: [{ recipient: pq.recipient, enc: '' }],
        unencrypted_suffix: '_unencrypted',
      };

      const encrypted = await encryptSopsYaml(tree, meta);
      const encPath = join(dir, 'out.enc.yaml');
      writeFileSync(encPath, encrypted);

      const cliPlain = execFileSync('sops', ['-d', encPath], {
        encoding: 'utf8',
        env: { ...process.env, SOPS_AGE_KEY_FILE: keyFile },
      });
      expect(parseYaml(cliPlain)).toEqual(tree);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('round-trips mac_only_encrypted and key_groups metadata variants', async () => {
    const macOnlyEnc = readFileSync(join(FIX, 'maconly/encrypted.yaml'), 'utf8');
    const orig = await decryptSopsYaml(macOnlyEnc, ID_A);
    expect(orig.metadata.mac_only_encrypted).toBe(true);

    const updated = { ...orig.data, added: 'brand-new-secret' };
    const reEncrypted = await encryptSopsYaml(updated, orig.metadata);
    const dec = await decryptSopsYaml(reEncrypted, ID_A);
    expect(dec.macVerified).toBe(true);
    expect(dec.metadata.mac_only_encrypted).toBe(true);
    expect(dec.data).toEqual(updated);

    // key_groups variant
    const kp = await generateAgeKeyPair();
    const kgMeta: SopsMetadata = {
      key_groups: [{ age: [{ recipient: kp.recipient, enc: '' }] }],
    };
    const kgEncrypted = await encryptSopsYaml({ alpha: 'one' }, kgMeta);
    const kgDec = await decryptSopsYaml(kgEncrypted, kp.identity);
    expect(kgDec.macVerified).toBe(true);
    expect(kgDec.data).toEqual({ alpha: 'one' });
    expect(Array.isArray(kgDec.metadata.key_groups)).toBe(true);
    expect(kgDec.metadata.age).toBeUndefined();
  });

  it('fails verification when ciphertext, MAC, or lastmodified is tampered with', async () => {
    const kp = await generateAgeKeyPair();
    const meta: SopsMetadata = {
      age: [{ recipient: kp.recipient, enc: '' }],
      unencrypted_suffix: '_unencrypted',
    };
    const encrypted = await encryptSopsYaml(
      { secret_key: 'top-secret-value', note_unencrypted: 'hello' },
      meta,
      { lastModified: '2026-12-20T06:00:00Z' },
    );

    // 1. Tamper with ciphertext leaf
    const tamperedLeaf = encrypted.replace(
      /secret_key: ENC\[AES256_GCM,data:([A-Za-z0-9+/])/,
      (_m, c: string) => `secret_key: ENC[AES256_GCM,data:${c === 'A' ? 'B' : 'A'}`,
    );
    expect(tamperedLeaf).not.toBe(encrypted);
    await expect(decryptSopsYaml(tamperedLeaf, kp.identity)).rejects.toBeInstanceOf(SopsIntegrityError);

    // 2. Tamper with MAC ciphertext
    const tamperedMac = encrypted.replace(
      /mac: ENC\[AES256_GCM,data:([A-Za-z0-9+/])/,
      (_m, c: string) => `mac: ENC[AES256_GCM,data:${c === 'A' ? 'B' : 'A'}`,
    );
    expect(tamperedMac).not.toBe(encrypted);
    await expect(decryptSopsYaml(tamperedMac, kp.identity)).rejects.toBeInstanceOf(SopsIntegrityError);

    // 3. Tamper with lastmodified (MAC AAD)
    const tamperedTime = encrypted.replace('2026-12-20T06:00:00Z', '2026-12-20T06:00:01Z');
    expect(tamperedTime).not.toBe(encrypted);
    await expect(decryptSopsYaml(tamperedTime, kp.identity)).rejects.toBeInstanceOf(SopsIntegrityError);

    // 4. Tamper with unencrypted leaf (covered by MAC when mac_only_encrypted is false)
    const tamperedPlain = encrypted.replace('note_unencrypted: hello', 'note_unencrypted: forged');
    expect(tamperedPlain).not.toBe(encrypted);
    await expect(decryptSopsYaml(tamperedPlain, kp.identity)).rejects.toBeInstanceOf(SopsIntegrityError);

    // 5. Strip MAC completely (SPM-01 fail-closed)
    const doc = parseYaml(encrypted) as Record<string, unknown>;
    delete (doc.sops as Record<string, unknown>).mac;
    await expect(decryptSopsYaml(stringifyYaml(doc), kp.identity)).rejects.toBeInstanceOf(SopsIntegrityError);
  });

  it('encrypts and round-trips without WebCrypto (no crypto.subtle)', async () => {
    const realCrypto = globalThis.crypto;
    const realGetRandomValues = realCrypto.getRandomValues.bind(realCrypto);
    vi.stubGlobal('crypto', { getRandomValues: realGetRandomValues });
    try {
      expect((globalThis.crypto as { subtle?: unknown }).subtle).toBeUndefined();
      const kp = await generateAgeKeyPair();
      const encrypted = await encryptSopsYaml(
        { 'site.example': 'no-webcrypto-password' },
        { age: [{ recipient: kp.recipient, enc: '' }] },
      );
      const dec = await decryptSopsYaml(encrypted, kp.identity);
      expect(dec.macVerified).toBe(true);
      expect(dec.data).toEqual({ 'site.example': 'no-webcrypto-password' });
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('fails closed on reserved sops key, missing recipients, invalid regex, or non-age master keys', async () => {
    const kp = await generateAgeKeyPair();
    const validMeta: SopsMetadata = { age: [{ recipient: kp.recipient, enc: '' }] };

    await expect(encryptSopsYaml({ sops: 'bad' }, validMeta)).rejects.toBeInstanceOf(SopsFormatError);
    await expect(encryptSopsYaml({ a: '1' }, {})).rejects.toBeInstanceOf(SopsFormatError);
    await expect(
      encryptSopsYaml({ a: '1' }, { ...validMeta, unencrypted_regex: '[bad' }),
    ).rejects.toBeInstanceOf(SopsFormatError);
    await expect(
      encryptSopsYaml({ a: '1' }, { ...validMeta, pgp: [{ fp: 'ABCD' }] }),
    ).rejects.toBeInstanceOf(SopsFormatError);
    await expect(
      encryptSopsYaml({ a: '1' }, { ...validMeta, kms: [{ arn: 'arn:aws:kms:...' }] }),
    ).rejects.toBeInstanceOf(SopsFormatError);
  });
});
