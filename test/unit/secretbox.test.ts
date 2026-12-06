import { randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { LocalKeyProvider, SecretBox, SecretBoxError } from '../../src/crypto/secretbox.ts';

const k1 = randomBytes(32);
const k2 = randomBytes(32);

describe('SecretBox (AES-256-GCM)', () => {
  const box = new SecretBox(new LocalKeyProvider(k1));

  it('round-trips and never repeats ciphertext (random nonce)', () => {
    const a = box.seal('s3cret', 'endpoints:1:secrets_enc');
    const b = box.seal('s3cret', 'endpoints:1:secrets_enc');
    expect(a.equals(b)).toBe(false);
    expect(box.open(a, 'endpoints:1:secrets_enc').toString()).toBe('s3cret');
    expect(a.includes(Buffer.from('s3cret'))).toBe(false);
  });

  it('fails when the ciphertext is moved to another row (AAD binding)', () => {
    const sealed = box.seal('s3cret', 'endpoints:1:secrets_enc');
    expect(() => box.open(sealed, 'endpoints:2:secrets_enc')).toThrow(SecretBoxError);
  });

  it('detects tampering', () => {
    const sealed = box.seal('s3cret', 'aad');
    const last = sealed.length - 1;
    sealed[last] = (sealed[last] ?? 0) ^ 0x01;
    expect(() => box.open(sealed, 'aad')).toThrow(/decryption failed/);
  });

  it('rejects wrong key, unknown format and truncation', () => {
    const sealed = box.seal('x', 'aad');
    expect(() => new SecretBox(new LocalKeyProvider(k2)).open(sealed, 'aad')).toThrow(
      /unknown key id/,
    );
    expect(() => box.open(Buffer.from([9, 0]), 'aad')).toThrow(/unsupported/);
    expect(() => box.open(sealed.subarray(0, 10), 'aad')).toThrow(/truncated/);
  });

  it('opens old ciphertext after key rotation', () => {
    const old = box.seal('legacy', 'aad');
    const rotated = new SecretBox(new LocalKeyProvider(k2, [k1]));
    expect(rotated.open(old, 'aad').toString()).toBe('legacy');
    expect(SecretBox.keyIdOf(rotated.seal('new', 'aad'))).not.toBe(SecretBox.keyIdOf(old));
  });

  it('rejects keys that are not 32 bytes', () => {
    expect(() => new LocalKeyProvider(randomBytes(16))).toThrow(/32 bytes/);
  });
});
