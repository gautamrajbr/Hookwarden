import { getInstance, listInstances } from '../src/flows/ops.ts';
import { sandboxDatabases } from './postgres.ts';
import { World } from './world.ts';

/**
 * `npm run demo`: a guided tour in about a minute. Same world as the sandbox, but on a simulated
 * clock, so grace windows of minutes or hours pass instantly. Each chapter breaks something real
 * and shows what Hookwarden does about it. The UI stays up afterwards to explore the results.
 */
const port = Number(process.env.PORT ?? 8080);
let clock = Math.floor(Date.now() / 60_000) * 60_000;
const minutes = (n: number): void => {
  clock += n * 60_000;
};

const bold = (s: string): string => (process.stdout.isTTY ? `\x1b[1m${s}\x1b[0m` : s);
const ok = (s: string): void => {
  console.log(`   ✓ ${s}`);
};
const say = (s: string): void => {
  console.log(`   ${s}`);
};
let chapter = 0;
const title = (s: string): void => {
  chapter++;
  console.log(`\n${bold(`${chapter}. ${s}`)}`);
};

const dbs = await sandboxDatabases('demo');
const w = await World.start({
  databaseUrl: dbs.hookwardenUrl,
  storeDatabaseUrl: dbs.storeUrl,
  port,
  now: () => clock,
});

async function drain(): Promise<void> {
  for (let i = 0; i < 30; i++) {
    await w.retryNow();
    await w.deliver(500);
    const { rows } = await w.pool.query<{ n: number }>(
      `select count(*)::int as n from delivery_jobs where state in ('pending','retrying','in_progress')`,
    );
    if (rows[0]?.n === 0) return;
  }
}

async function steps(orderId: string): Promise<string> {
  const inst = (await listInstances(w.pool, { anchor: orderId, limit: 1 })).items[0];
  if (!inst) return '(not tracked yet)';
  const d = await getInstance(w.pool, inst.id);
  return d.steps.map((s) => `${s.key}=${s.status}`).join('  ');
}

async function openViolations(): Promise<
  { id: string; anchorKey: string; stepKey: string; detail: string | null }[]
> {
  const r = await w.api<{
    items: { id: string; anchorKey: string; stepKey: string; detail: string | null }[];
  }>('GET', '/violations?open=true&limit=50', 'viewer');
  return r.body.items;
}

console.log(bold('\nHookwarden demo') + ' — PSP → Hookwarden → shop → 3PL, on a simulated clock');

title('A normal order');
const happy = await w.checkout();
await w.deliver();
minutes(2);
await w.check();
ok(`order ${happy.orderId}: payment captured, webhook delivered, supplier order placed`);
say(await steps(happy.orderId));

title('The shop goes down while 50 customers pay');
w.store.setChaos({ down: true });
const beforeOutage = w.store.received.webhooks;
for (let i = 0; i < 50; i++) await w.checkout();
await w.psp.flush();
await w.deliver(500);
ok('every webhook was acknowledged to the PSP only after it was committed to Postgres');
say(
  `shop processed ${w.store.received.webhooks - beforeOutage} of them so far; deliveries are retrying with backoff`,
);
w.store.setChaos({ down: false });
await drain();
ok(
  `shop is back: all delivered; it processed each one once (duplicates it had to skip: ${w.store.received.duplicates})`,
);

title('The PSP silently stops sending webhooks');
w.psp.setChaos({ disableWebhooks: true });
const silent = [];
for (let i = 0; i < 5; i++) silent.push(await w.checkout());
await w.psp.flush();
say('5 customers paid; the shop heard nothing');
minutes(2);
const [sweep] = await w.sweepGaps();
ok(
  `gap detector compared the PSP's records with the inbox: ${sweep?.missing ?? 0} webhooks never arrived`,
);
await drain();
ok(
  `recovered events delivered to the shop (marked x-hookwarden-source: recovered): ${w.store.received.recovered}`,
);
await w.reconcile();
w.psp.setChaos({ disableWebhooks: false });

title('The shop acknowledges a webhook, then crashes before telling the supplier');
w.store.setChaos({ loseAfterAck: 1 });
const lost = await w.checkout();
await w.deliver();
minutes(1);
await w.check();
say(`right after: ${await steps(lost.orderId)}`);
minutes(16);
say('16 minutes later (the step has a 15 minute grace window)…');
await w.check();
const v = (await openViolations()).find((x) => x.anchorKey === lost.orderId);
ok(`violation: ${v?.stepKey ?? '?'} — ${v?.detail ?? ''}`);
await w.reconcile();
const proposed = await w.api<{ id: string }>(
  'POST',
  `/violations/${v?.id ?? ''}/remediations`,
  'operator',
  {
    action: 'retry_supplier_order',
  },
);
say('an operator proposes the remediation the flow declares: retry_supplier_order');
const self = await w.api('POST', `/remediations/${proposed.body.id}/approve`, 'operator');
say(`the operator cannot approve it themselves (HTTP ${self.status}); an admin does`);
await w.api('POST', `/remediations/${proposed.body.id}/approve`, 'admin');
await drain();
await w.reconcile();
await w.check();
const closed = await w.api<{ items: { anchorKey: string; closeReason: string | null }[] }>(
  'GET',
  '/violations?limit=50',
  'viewer',
);
ok(
  `shop re-placed the supplier order; violation closed as "${closed.body.items.find((x) => x.anchorKey === lost.orderId)?.closeReason ?? '?'}"`,
);

title('Someone refunds a payment from the PSP dashboard; the shop never hears of it');
const refunded = await w.checkout();
await w.deliver();
minutes(1);
await w.check();
w.psp.refund(refunded.paymentId, { webhook: false });
minutes(3);
await w.check();
const money = (await openViolations()).find((x) => x.anchorKey === refunded.orderId);
ok(`watched invariant broke: ${money?.stepKey ?? '?'} — ${money?.detail ?? ''}`);

console.log(`
${bold('Explore the results')}
  UI           ${w.url}/ui   (instances, evidence timelines, violations, gaps, alerts)
  Sign in      username ${w.login.username}  password ${w.login.password}
  API token    ${w.tokens.admin}   (for the API, or "Sign in with an API token")

The simulated clock is frozen now; Ctrl+C to exit (data is discarded).
`);

const shutdown = async (): Promise<void> => {
  await w.stop();
  await dbs.stop();
  process.exit(0);
};
process.on('SIGINT', () => void shutdown());
process.on('SIGTERM', () => void shutdown());
if (process.env.DEMO_EXIT === '1') await shutdown();
