import { randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { loadConfig } from '../../src/config/index.ts';
import { createSecretBox } from '../../src/crypto/keys.ts';
import { ociVaultKeyProvider, type KmsClient } from '../../src/crypto/oci-vault.ts';
import { SecretBox, SecretBoxError } from '../../src/crypto/secretbox.ts';

/** Stand-in for OCI KMS: "wraps" by remembering plaintexts under random ciphertext ids. */
function fakeKms(): KmsClient & { wrap(k: Buffer): string; calls: string[] } {
  const store = new Map<string, Buffer>();
  const calls: string[] = [];
  return {
    calls,
    wrap(k) {
      const c = randomBytes(24).toString('base64');
      store.set(c, k);
      return c;
    },
    decrypt(keyId, ciphertext) {
      calls.push(`decrypt:${keyId}`);
      const k = store.get(ciphertext);
      return k ? Promise.resolve(Buffer.from(k)) : Promise.reject(new Error('InvalidParameter'));
    },
    generateDataKey() {
      const k = randomBytes(32);
      return Promise.resolve({ ciphertext: this.wrap(k), plaintext: k });
    },
  };
}

const KEY = 'ocid1.key.oc1.ap-mumbai-1.example';
const base = {
  cryptoEndpoint: 'https://x-crypto.kms.ap-mumbai-1.oraclecloud.com',
  keyId: KEY,
  auth: 'instance_principal' as const,
};

describe('oci-vault key provider', () => {
  it('unwraps current + previous data keys once at startup; sealing stays local', async () => {
    const kms = fakeKms();
    const oldKey = randomBytes(32);
    const newKey = randomBytes(32);
    const oldBox = await ociVaultKeyProvider({ ...base, wrappedKeys: [kms.wrap(oldKey)] }, kms);
    const sealed = new SecretBox(oldBox).seal('whsec_abc', 'endpoints:1:secrets_enc');

    const rotated = await ociVaultKeyProvider(
      { ...base, wrappedKeys: [kms.wrap(newKey), kms.wrap(oldKey)] },
      kms,
    );
    const box = new SecretBox(rotated);
    expect(box.open(sealed, 'endpoints:1:secrets_enc').toString()).toBe('whsec_abc');
    expect(SecretBox.keyIdOf(box.seal('x', 'a'))).not.toBe(SecretBox.keyIdOf(sealed));
    expect(kms.calls).toEqual([`decrypt:${KEY}`, `decrypt:${KEY}`, `decrypt:${KEY}`]);
  });

  it('fails closed: KMS errors and wrong-size keys stop startup', async () => {
    const kms = fakeKms();
    await expect(ociVaultKeyProvider({ ...base, wrappedKeys: ['bogus'] }, kms)).rejects.toThrow(
      /could not unwrap the data key: InvalidParameter/,
    );
    await expect(
      ociVaultKeyProvider({ ...base, wrappedKeys: [kms.wrap(randomBytes(16))] }, kms),
    ).rejects.toThrow(SecretBoxError);
    await expect(ociVaultKeyProvider({ ...base, wrappedKeys: [] }, kms)).rejects.toThrow(
      /no wrapped key/,
    );
  });

  it('config: KEY_PROVIDER=oci-vault requires endpoint, key OCID and wrapped key', async () => {
    const env = { DATABASE_URL: 'postgres://u:p@localhost/db', KEY_PROVIDER: 'oci-vault' };
    expect(() => loadConfig(env)).toThrow(/OCI_KMS_CRYPTO_ENDPOINT.*required/s);
    const kms = fakeKms();
    const config = loadConfig({
      ...env,
      OCI_KMS_CRYPTO_ENDPOINT: base.cryptoEndpoint,
      OCI_KMS_KEY_ID: KEY,
      HOOKWARDEN_WRAPPED_KEY: kms.wrap(randomBytes(32)),
    });
    const box = await createSecretBox(config, kms);
    expect(box.open(box.seal('s', 'a'), 'a').toString()).toBe('s');
  });
});
