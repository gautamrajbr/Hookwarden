import type * as OciCommon from 'oci-common';
import type * as OciKeyManagement from 'oci-keymanagement';
import { LocalKeyProvider, SecretBoxError, type KeyProvider } from './secretbox.ts';

/**
 * `oci-vault` key provider (envelope encryption). The master key never sits in the environment:
 * only its *wrapped* form does (ciphertext from OCI Vault / KMS). At startup Hookwarden asks KMS to
 * unwrap it once and keeps the 32-byte data key in memory; per-secret encryption stays local
 * (AES-256-GCM in SecretBox), so KMS is not on the hot path and an outage after boot changes nothing.
 * Rotation: generate a new wrapped key, move the old one to HOOKWARDEN_WRAPPED_KEY_PREVIOUS, run
 * `hookwarden keys rotate`.
 *
 * Auth: instance principals on OCI compute (no credentials on disk; grant the instance's dynamic
 * group `use keys` on the key), resource principals in OCI Functions/OKE workloads, or an OCI CLI
 * config file for local use. The OCI SDK is an optional dependency, loaded only for this provider.
 */
export type OciAuth = 'instance_principal' | 'resource_principal' | 'config_file';

export interface OciVaultOptions {
  /** Vault crypto endpoint, e.g. https://abc123-crypto.kms.ap-mumbai-1.oraclecloud.com */
  cryptoEndpoint: string;
  /** OCID of the master encryption key in the vault. */
  keyId: string;
  /** Wrapped data keys (base64 ciphertext from KMS): current first, then previous ones. */
  wrappedKeys: string[];
  auth: OciAuth;
  configFile?: string | undefined;
  profile?: string | undefined;
}

/** The two KMS operations Hookwarden uses. Injectable so tests need no OCI account. */
export interface KmsClient {
  decrypt(keyId: string, ciphertext: string): Promise<Buffer>;
  generateDataKey(keyId: string): Promise<{ ciphertext: string; plaintext: Buffer }>;
}

export async function ociVaultKeyProvider(
  opts: OciVaultOptions,
  kms?: KmsClient,
): Promise<KeyProvider> {
  if (opts.wrappedKeys.length === 0) throw new SecretBoxError('no wrapped key configured');
  const client = kms ?? (await createKmsClient(opts));
  const keys: Buffer[] = [];
  for (const wrapped of opts.wrappedKeys) {
    let plain: Buffer;
    try {
      plain = await client.decrypt(opts.keyId, wrapped);
    } catch (err) {
      throw new SecretBoxError(
        `OCI Vault could not unwrap the data key: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
    if (plain.length !== 32) {
      plain.fill(0);
      throw new SecretBoxError('unwrapped data key must be 32 bytes (AES-256)');
    }
    keys.push(plain);
  }
  const [current, ...previous] = keys;
  if (!current) throw new SecretBoxError('no wrapped key configured');
  return new LocalKeyProvider(current, previous);
}

/** Real KMS client from the OCI SDK (optional dependency, imported on demand). */
export async function createKmsClient(
  opts: Pick<OciVaultOptions, 'cryptoEndpoint' | 'auth' | 'configFile' | 'profile'>,
): Promise<KmsClient> {
  let common: typeof OciCommon;
  let km: typeof OciKeyManagement;
  try {
    [common, km] = await Promise.all([import('oci-common'), import('oci-keymanagement')]);
  } catch {
    throw new SecretBoxError(
      'KEY_PROVIDER=oci-vault needs the optional packages oci-common and oci-keymanagement (npm install)',
    );
  }
  const provider =
    opts.auth === 'instance_principal'
      ? await new common.InstancePrincipalsAuthenticationDetailsProviderBuilder().build()
      : opts.auth === 'resource_principal'
        ? common.ResourcePrincipalAuthenticationDetailsProvider.builder()
        : new common.ConfigFileAuthenticationDetailsProvider(opts.configFile, opts.profile);
  const client = new km.KmsCryptoClient({ authenticationDetailsProvider: provider });
  client.endpoint = opts.cryptoEndpoint;
  return {
    async decrypt(keyId, ciphertext) {
      const res = await client.decrypt({ decryptDataDetails: { keyId, ciphertext } });
      return Buffer.from(res.decryptedData.plaintext, 'base64');
    },
    async generateDataKey(keyId) {
      const res = await client.generateDataEncryptionKey({
        generateKeyDetails: {
          keyId,
          includePlaintextKey: true,
          keyShape: { algorithm: km.models.KeyShape.Algorithm.Aes, length: 32 },
        },
      });
      const { ciphertext, plaintext } = res.generatedKey;
      if (!plaintext) throw new SecretBoxError('KMS returned no plaintext key');
      return { ciphertext, plaintext: Buffer.from(plaintext, 'base64') };
    },
  };
}
