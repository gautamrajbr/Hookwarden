import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';

/**
 * Envelope for secrets at rest (endpoint secrets, outbound secrets, PSP credentials).
 * AES-256-GCM, random 96-bit nonce, AAD binds the ciphertext to where it is stored
 * ("table:id:column"), so a sealed value copied to another row fails to open.
 *
 * Wire format: [0x01][keyIdLen:u8][keyId:utf8][nonce:12][tag:16][ciphertext]
 */
const VERSION = 0x01;
const NONCE_LEN = 12;
const TAG_LEN = 16;

export interface KeyProvider {
  /** Key id used for new seals. */
  readonly currentKeyId: string;
  /** Raw 32-byte key for an id (current or previous, for rotation). */
  getKey(keyId: string): Buffer;
}

export class SecretBoxError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SecretBoxError';
  }
}

/** Stable, non-secret identifier for a key: first 8 hex chars of sha256(key). */
export function keyIdFor(key: Buffer): string {
  return `k${createHash('sha256').update(key).digest('hex').slice(0, 8)}`;
}

/** Keys from config: current master key plus optional previous keys (rotation). */
export class LocalKeyProvider implements KeyProvider {
  readonly currentKeyId: string;
  private readonly keys = new Map<string, Buffer>();

  constructor(current: Buffer, previous: Buffer[] = []) {
    for (const k of [current, ...previous]) {
      if (k.length !== 32) throw new SecretBoxError('master keys must be 32 bytes');
      this.keys.set(keyIdFor(k), k);
    }
    this.currentKeyId = keyIdFor(current);
  }

  static fromBase64(current: string, previous: string[] = []): LocalKeyProvider {
    return new LocalKeyProvider(
      Buffer.from(current, 'base64'),
      previous.map((p) => Buffer.from(p, 'base64')),
    );
  }

  getKey(keyId: string): Buffer {
    const k = this.keys.get(keyId);
    if (!k) throw new SecretBoxError(`unknown key id ${keyId}`);
    return k;
  }
}

export class SecretBox {
  private readonly keys: KeyProvider;

  constructor(keys: KeyProvider) {
    this.keys = keys;
  }

  /** Key id new seals use; values sealed under another id are due for rotation. */
  get currentKeyId(): string {
    return this.keys.currentKeyId;
  }

  seal(plaintext: Buffer | string, aad: string): Buffer {
    const keyId = Buffer.from(this.keys.currentKeyId, 'utf8');
    if (keyId.length > 255) throw new SecretBoxError('key id too long');
    const nonce = randomBytes(NONCE_LEN);
    const cipher = createCipheriv('aes-256-gcm', this.keys.getKey(this.keys.currentKeyId), nonce);
    cipher.setAAD(Buffer.from(aad, 'utf8'));
    const ct = Buffer.concat([
      cipher.update(typeof plaintext === 'string' ? Buffer.from(plaintext, 'utf8') : plaintext),
      cipher.final(),
    ]);
    return Buffer.concat([
      Buffer.from([VERSION, keyId.length]),
      keyId,
      nonce,
      cipher.getAuthTag(),
      ct,
    ]);
  }

  open(sealed: Buffer, aad: string): Buffer {
    if (sealed.length < 2 || sealed[0] !== VERSION) throw new SecretBoxError('unsupported format');
    const idLen = sealed[1] ?? 0;
    const headerLen = 2 + idLen + NONCE_LEN + TAG_LEN;
    if (sealed.length < headerLen) throw new SecretBoxError('truncated ciphertext');
    const keyId = sealed.subarray(2, 2 + idLen).toString('utf8');
    const nonce = sealed.subarray(2 + idLen, 2 + idLen + NONCE_LEN);
    const tag = sealed.subarray(2 + idLen + NONCE_LEN, headerLen);
    const decipher = createDecipheriv('aes-256-gcm', this.keys.getKey(keyId), nonce);
    decipher.setAAD(Buffer.from(aad, 'utf8'));
    decipher.setAuthTag(tag);
    try {
      return Buffer.concat([decipher.update(sealed.subarray(headerLen)), decipher.final()]);
    } catch {
      throw new SecretBoxError('decryption failed (wrong key, wrong AAD or tampered data)');
    }
  }

  /** Key id a sealed value was encrypted with (for rotation reports). */
  static keyIdOf(sealed: Buffer): string {
    const idLen = sealed[1] ?? 0;
    return sealed.subarray(2, 2 + idLen).toString('utf8');
  }
}
