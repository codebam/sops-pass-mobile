import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  generateAgeKeyPair,
  generateClassicalAgeKeyPair,
  isPqIdentity,
  isPqRecipient,
  looksLikeAgeIdentity,
  looksLikeAgeRecipient,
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
});
