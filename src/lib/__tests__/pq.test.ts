import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import * as age from 'age-encryption';
import {
  generateAgeKeyPair,
  generateClassicalAgeKeyPair,
  isPqIdentity,
  isPqRecipient,
  looksLikeAgeIdentity,
  looksLikeAgeRecipient,
  prepareAgeIdentity,
  recipientForIdentity,
} from '../age';
import { decryptSopsYaml } from '../sops';
import { deviceKeySelfTest } from '../selftest';

describe('post-quantum age (ML-KEM-768 + X25519)', () => {
  it('generateAgeKeyPair produces a valid PQ keypair by default', async () => {
    const kp = await generateAgeKeyPair();
    expect(isPqIdentity(kp.identity)).toBe(true);
    expect(isPqRecipient(kp.recipient)).toBe(true);
    expect(looksLikeAgeIdentity(kp.identity)).toBe(true);
    expect(looksLikeAgeRecipient(kp.recipient)).toBe(true);
    expect(await recipientForIdentity(kp.identity)).toBe(kp.recipient);
  });

  it('validators distinguish emitted PQ and classical shapes and reject swapped payload lengths', async () => {
    const pq = await generateAgeKeyPair();
    const classical = await generateClassicalAgeKeyPair();
    expect(pq.identity).toHaveLength(77);
    expect(pq.recipient).toHaveLength(1959);
    expect(classical.identity).toHaveLength(74);
    expect(classical.recipient).toHaveLength(62);
    expect(looksLikeAgeIdentity(pq.identity)).toBe(true);
    expect(looksLikeAgeIdentity(classical.identity)).toBe(true);
    expect(looksLikeAgeRecipient(pq.recipient)).toBe(true);
    expect(looksLikeAgeRecipient(classical.recipient)).toBe(true);
    // A PQ recipient payload cannot pass as classical and vice versa.
    expect(looksLikeAgeRecipient('age1' + pq.recipient.slice(7))).toBe(false);
    expect(looksLikeAgeRecipient('age1pq1' + classical.recipient.slice(4))).toBe(false);
    // Wrong length on either family is rejected.
    expect(looksLikeAgeIdentity(pq.identity.slice(0, -1))).toBe(false);
    expect(looksLikeAgeIdentity(classical.identity + 'Q')).toBe(false);
    expect(looksLikeAgeRecipient(pq.recipient + 'q')).toBe(false);
    expect(looksLikeAgeRecipient(classical.recipient.slice(0, -1))).toBe(false);
  });

  it('derives the exact same age1pq1 recipient as age-keygen -pq', async () => {
    const out = execFileSync('age-keygen', ['-pq'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    const pub = out.match(/age1pq1[a-z0-9]+/)?.[0];
    const sec = out.match(/AGE-SECRET-KEY-PQ-1[A-Z0-9]+/)?.[0];
    expect(pub).toBeTruthy();
    expect(sec).toBeTruthy();
    expect(await recipientForIdentity(sec!)).toBe(pub);
  });

  it('decrypts a real sops CLI PQ-encrypted YAML file and verifies MAC', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'sops-pass-pq-'));
    try {
      const kp = await generateAgeKeyPair();
      const plainPath = join(dir, 'plain.yaml');
      writeFileSync(plainPath, 'github:\n  password: super-secret-pq-value\n  otp: otpauth://totp/Test:user?secret=JBSWY3DPEHPK3PXP\n');
      const encrypted = execFileSync('sops', ['--config', '/dev/null', '-e', plainPath], {
        encoding: 'utf8',
        env: { ...process.env, SOPS_AGE_RECIPIENTS: kp.recipient },
      });
      const res = await decryptSopsYaml(encrypted, kp.identity);
      expect(res.macVerified).toBe(true);
      expect(res.usedRecipient).toBe(kp.recipient);
      expect((res.data.github as Record<string, unknown>).password).toBe('super-secret-pq-value');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('supports dual-key fallback during migration (PQ primary + classical fallback)', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'sops-pass-migrate-'));
    try {
      const classical = await generateClassicalAgeKeyPair();
      const pq = await generateAgeKeyPair();
      const plainPath = join(dir, 'plain.yaml');
      writeFileSync(plainPath, 'demo: still-readable-during-migration\n');

      // 1. Vault still encrypted only to classical key -> fallback succeeds
      const encClassical = execFileSync('sops', ['--config', '/dev/null', '-e', plainPath], {
        encoding: 'utf8',
        env: { ...process.env, SOPS_AGE_RECIPIENTS: classical.recipient },
      });
      const r1 = await decryptSopsYaml(encClassical, [pq.identity, classical.identity]);
      expect(r1.macVerified).toBe(true);
      expect(r1.data.demo).toBe('still-readable-during-migration');
      expect(r1.usedRecipient).toBe(classical.recipient);

      // 2. Vault updated to include PQ key -> primary PQ key wins
      const encBoth = execFileSync('sops', ['--config', '/dev/null', '-e', plainPath], {
        encoding: 'utf8',
        env: { ...process.env, SOPS_AGE_RECIPIENTS: `${classical.recipient},${pq.recipient}` },
      });
      const r2 = await decryptSopsYaml(encBoth, [pq.identity, classical.identity]);
      expect(r2.macVerified).toBe(true);
      expect(r2.data.demo).toBe('still-readable-during-migration');
      expect(r2.usedRecipient).toBe(pq.recipient);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('passes on-device self-test for a PQ identity even when Response stringifies ReadableStream (React Native)', async () => {
    const kp = await generateAgeKeyPair();
    const OrigResponse = globalThis.Response;
    // Simulate React Native's fetch polyfill where new Response(ReadableStream).arrayBuffer()
    // returns UTF-8 bytes of "[object ReadableStream]".
    globalThis.Response = class BrokenResponse {
      private body: unknown;
      constructor(body: unknown) {
        this.body = body;
      }
      async arrayBuffer() {
        const s = String(this.body);
        return new TextEncoder().encode(s).buffer;
      }
    } as unknown as typeof Response;
    try {
      const res = await deviceKeySelfTest(kp.identity);
      expect(res.ok).toBe(true);
      expect(res.derivedRecipient).toBe(kp.recipient);
      expect(res.message).toContain('PASS');
    } finally {
      globalThis.Response = OrigResponse;
    }
  });

  it('hoists PQ keygen to once per identity across multiple stanzas and zeroes secrets on dispose (SPM-17)', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'sops-pass-hoist-'));
    try {
      const k0 = await generateAgeKeyPair();
      const k1 = await generateAgeKeyPair();
      const k2 = await generateAgeKeyPair();
      const plainPath = join(dir, 'plain.yaml');
      writeFileSync(plainPath, 'secret: multi-stanza-hoist\n');
      const encrypted = execFileSync('sops', ['--config', '/dev/null', '-e', plainPath], {
        encoding: 'utf8',
        env: { ...process.env, SOPS_AGE_RECIPIENTS: `${k0.recipient},${k1.recipient},${k2.recipient}` },
      });

      const stranger = await generateAgeKeyPair();
      const seenIdentities: unknown[] = [];
      const origAdd = age.Decrypter.prototype.addIdentity;
      const spy = vi.spyOn(age.Decrypter.prototype, 'addIdentity').mockImplementation(function (
        this: age.Decrypter,
        id: string | CryptoKey | age.Identity,
      ) {
        seenIdentities.push(id);
        return origAdd.call(this, id);
      });
      try {
        const res = await decryptSopsYaml(encrypted, [stranger.identity, k2.identity]);
        expect(res.macVerified).toBe(true);
        expect(res.usedRecipient).toBe(k2.recipient);
        // 3 stanzas tried with stranger + 1 matching stanza with k2 = 4 calls, but only 2 distinct Identity instances (1 per identity).
        expect(seenIdentities.length).toBe(4);
        expect(new Set(seenIdentities).size).toBe(2);
      } finally {
        spy.mockRestore();
      }

      // Calling dispose() zeroes the held secret key so unwrapFileKey can no longer decrypt.
      const e = new age.Encrypter();
      const { makeAgeRecipient, encryptToBytes } = await import('../age');
      e.addRecipient(makeAgeRecipient(k0.recipient));
      const blob = await encryptToBytes(e, new Uint8Array(32).fill(7));
      const prepared = prepareAgeIdentity(k0.identity);
      expect(prepared.recipient).toBe(k0.recipient);
      const d1 = new age.Decrypter();
      d1.addIdentity(prepared.identity);
      const { decryptToBytes } = await import('../age');
      expect(Array.from(await decryptToBytes(d1, blob))).toEqual(Array.from(new Uint8Array(32).fill(7)));
      prepared.dispose();
      const d2 = new age.Decrypter();
      d2.addIdentity(prepared.identity);
      await expect(decryptToBytes(d2, blob)).rejects.toThrow();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
