import { randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { rotateSecrets } from '../../src/crypto/keys.ts';
import { LocalKeyProvider, SecretBox } from '../../src/crypto/secretbox.ts';
import { createDestination, createEndpoint, findEndpointBySlug } from '../../src/endpoints/repo.ts';
import {
  createPspConnection,
  getPspConnection,
  loadCredentials,
} from '../../src/gaps/connections.ts';
import { createTestDb } from '../helpers/pg.ts';

describe('master key rotation', () => {
  it('re-encrypts every stored secret under the new key; old key can then be retired', async () => {
    const { pool } = await createTestDb();
    const oldKey = randomBytes(32);
    const newKey = randomBytes(32);
    const oldBox = new SecretBox(new LocalKeyProvider(oldKey));
    const ep = await createEndpoint(
      pool,
      oldBox,
      { slug: 'rot', name: 'rot', provider: 'razorpay', secret: 'endpoint-secret-1' },
      { allowUnsigned: false },
    );
    await createDestination(pool, oldBox, {
      endpointId: ep.id,
      name: 'd',
      url: 'https://d.example.com',
    });
    const conn = await createPspConnection(
      pool,
      oldBox,
      { name: 'rzp-rot', keyId: 'rzp_test_1', keySecret: 'key-secret-1', injectEndpointId: ep.id },
      { allowHttp: false },
    );

    const rotating = new SecretBox(new LocalKeyProvider(newKey, [oldKey]));
    const report = await rotateSecrets(pool, rotating);
    expect(report).toEqual([
      { column: 'endpoints.secrets_enc', total: 2, rotated: 1 }, // + built-in system endpoint (no secrets)
      { column: 'destinations.outbound_secret_enc', total: 1, rotated: 1 },
      { column: 'psp_connections.credentials_enc', total: 1, rotated: 1 },
    ]);
    expect((await rotateSecrets(pool, rotating)).every((r) => r.rotated === 0)).toBe(true);

    // Only the new key from here on.
    const newOnly = new SecretBox(new LocalKeyProvider(newKey));
    const found = await findEndpointBySlug(pool, newOnly, 'rot');
    expect(found?.secrets.map((s) => s.toString())).toEqual(['endpoint-secret-1']);
    const c = await getPspConnection(pool, conn.id);
    if (!c) throw new Error('connection missing');
    expect((await loadCredentials(pool, newOnly, c.id)).keySecret).toBe('key-secret-1');
  });
});
