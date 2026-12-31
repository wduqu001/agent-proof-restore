import { mkdirSync, writeFileSync } from 'node:fs';
import { setTimeout as sleep } from 'node:timers/promises';
import { createClients, readOutputs } from '../src/aws';
import { requireMode } from '../src/aws-env';
import { proveAndRecord } from '../src/evidence';

async function main() {
  requireMode(process.env, 'personal');
  const clients = createClients();
  let file = '';
  const evidence = await proveAndRecord({
    clients, out: await readOutputs(clients),
    sleep: async (ms) => { await sleep(ms); }, log: console.log, now: () => new Date(),
  }, (record) => {
    mkdirSync('evidence', { recursive: true });
    file = `evidence/${record.startedAt.replace(/[:.]/g, '-')}.json`;
    writeFileSync(file, JSON.stringify(record, null, 2));
    if (!record.passed) console.error(`Failed run recorded in ${file}`);
  });

  console.log('');
  for (const [name, t] of Object.entries(evidence.before)) {
    const now = evidence.afterDamage[name]?.rows ?? 'dropped';
    console.log(`  ${name}: ${t.rows} rows before, ${now} after damage, ${evidence.restored[name]?.rows ?? 'missing'} restored`);
  }
  evidence.differences.forEach((d) => console.log(`  DIFFERENCE ${d}`));
  console.log(`\n${evidence.passed ? 'PASS' : 'FAIL'}: restore took ${evidence.restoreSeconds}s. Evidence: ${file}`);
  if (!evidence.passed || evidence.cleanupError) process.exitCode = 1;
}
main().catch((e) => { console.error(`FAIL: ${(e as Error).message}`); process.exitCode = 1; });
