import type { Config } from '../config/index.ts';
import type { Pool } from '../db/pool.ts';
import { outboundSecretAad, secretAad } from '../endpoints/repo.ts';
import { credentialsAad } from '../gaps/connections.ts';
import { ociVaultKeyProvider, type KmsClient } from './oci-vault.ts';
import { LocalKeyProvider, SecretBox, SecretBoxError } from './secretbox.ts';

/** SecretBox from configuration: a local master key, or a data key unwrapped by OCI Vault. */
export async function createSecretBox(config: Config, kms?: KmsClient): Promise<SecretBox> {
  if (config.KEY_PROVIDER === 'oci-vault') {
    const keys = await ociVaultKeyProvider(
      {
        cryptoEndpoint: config.OCI_KMS_CRYPTO_ENDPOINT ?? '',
        keyId: config.OCI_KMS_KEY_ID ?? '',
        wrappedKeys: [
          config.HOOKWARDEN_WRAPPED_KEY ?? '',
          ...config.HOOKWARDEN_WRAPPED_KEY_PREVIOUS,
        ],
        auth: config.OCI_AUTH,
        configFile: config.OCI_CONFIG_FILE,
        profile: config.OCI_CONFIG_PROFILE,
      },
      kms,
    );
    return new SecretBox(keys);
  }
  if (!config.HOOKWARDEN_MASTER_KEY) {
    throw new SecretBoxError('HOOKWARDEN_MASTER_KEY is required (32 bytes, base64)');
  }
  return new SecretBox(
    LocalKeyProvider.fromBase64(
      config.HOOKWARDEN_MASTER_KEY,
      config.HOOKWARDEN_MASTER_KEY_PREVIOUS,
    ),
  );
}

export interface RotationReport {
  column: string;
  total: number;
  rotated: number;
}

/**
 * Re-encrypt every stored secret under the current key (after adding a new key and moving the old
 * one to *_PREVIOUS). Idempotent and safe to re-run: rows already on the current key are skipped,
 * and each update only applies if the row still holds the value that was read.
 */
export async function rotateSecrets(pool: Pool, box: SecretBox): Promise<RotationReport[]> {
  const current = box.currentKeyId;
  const due = (b: Buffer): boolean => SecretBox.keyIdOf(b) !== current;

  const endpoints = await pool.query<{ id: string; secrets_enc: Buffer[] }>(
    'select id, secrets_enc from endpoints',
  );
  let epRotated = 0;
  for (const r of endpoints.rows) {
    if (!r.secrets_enc.some(due)) continue;
    const next = r.secrets_enc.map((b) =>
      due(b) ? box.seal(box.open(b, secretAad(r.id)), secretAad(r.id)) : b,
    );
    const res = await pool.query(
      'update endpoints set secrets_enc = $2 where id = $1 and secrets_enc = $3',
      [r.id, next, r.secrets_enc],
    );
    epRotated += res.rowCount ?? 0;
  }

  const single = async (table: string, column: string, aad: (id: string) => string) => {
    const { rows } = await pool.query<{ id: string; v: Buffer }>(
      `select id, ${column} as v from ${table}`,
    );
    let rotated = 0;
    for (const r of rows) {
      if (!due(r.v)) continue;
      const res = await pool.query(
        `update ${table} set ${column} = $2 where id = $1 and ${column} = $3`,
        [r.id, box.seal(box.open(r.v, aad(r.id)), aad(r.id)), r.v],
      );
      rotated += res.rowCount ?? 0;
    }
    return { column: `${table}.${column}`, total: rows.length, rotated };
  };

  return [
    { column: 'endpoints.secrets_enc', total: endpoints.rows.length, rotated: epRotated },
    await single('destinations', 'outbound_secret_enc', outboundSecretAad),
    await single('psp_connections', 'credentials_enc', credentialsAad),
  ];
}
