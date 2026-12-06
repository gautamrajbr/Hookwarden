import { MockPsp } from './server.ts';

/** Standalone mock PSP for the sandbox: `node sandbox/mock-psp/main.ts`. */
const psp = new MockPsp({
  keyId: process.env.MOCK_PSP_KEY_ID ?? 'rzp_test_mock',
  keySecret: process.env.MOCK_PSP_KEY_SECRET ?? 'mock_key_secret',
  webhookUrl: process.env.MOCK_PSP_WEBHOOK_URL ?? null,
  webhookSecret: process.env.MOCK_PSP_WEBHOOK_SECRET ?? 'mock_webhook_secret',
});
await psp.start(
  Number(process.env.MOCK_PSP_PORT ?? 4010),
  process.env.MOCK_PSP_HOST ?? '127.0.0.1',
);
console.log(`mock PSP listening on ${psp.url} (webhooks → ${psp.webhookUrl ?? 'none'})`);

const shutdown = (): void => {
  void psp.stop().then(() => process.exit(0));
};
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
