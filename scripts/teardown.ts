import {
  DeleteBackupVaultLockConfigurationCommand, DeleteRecoveryPointCommand, DescribeBackupVaultCommand,
  paginateListRecoveryPointsByBackupVault,
} from '@aws-sdk/client-backup';
import { DescribeDBInstancesCommand, ModifyDBInstanceCommand } from '@aws-sdk/client-rds';
import { createInterface } from 'node:readline/promises';
import { createClients, readOutputs } from '../src/aws';
import { requireMode } from '../src/aws-env';
import { RESTORED_PREFIX, STACK_NAME } from '../src/config';

/** Lifts the protections so that `cdk destroy` can finish. Works only while the lock is in governance mode. */
async function main() {
  requireMode(process.env, 'personal');
  const c = createClients();
  const out = await readOutputs(c);

  const vault = await c.backup.send(new DescribeBackupVaultCommand({ BackupVaultName: out.VaultName }));
  if (vault.LockDate && vault.LockDate.getTime() <= Date.now()) {
    throw new Error('The vault is in compliance mode and its grace time is over. Nobody can remove it early.');
  }
  const points: string[] = [];
  for await (const page of paginateListRecoveryPointsByBackupVault({ client: c.backup }, { BackupVaultName: out.VaultName })) {
    points.push(...(page.RecoveryPoints ?? []).map((p) => p.RecoveryPointArn!));
  }

  console.log(`This permanently deletes ${points.length} backup(s) in ${out.VaultName} and unprotects ${out.DbInstanceId}.`);
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  const answer = await rl.question(`Type ${STACK_NAME} to continue: `);
  rl.close();
  if (answer.trim() !== STACK_NAME) { console.log('Cancelled. Nothing changed.'); return; }

  await c.backup.send(new DeleteBackupVaultLockConfigurationCommand({ BackupVaultName: out.VaultName }));
  for (const RecoveryPointArn of points) {
    await c.backup.send(new DeleteRecoveryPointCommand({ BackupVaultName: out.VaultName, RecoveryPointArn }));
  }
  await c.rds.send(new ModifyDBInstanceCommand({
    DBInstanceIdentifier: out.DbInstanceId, DeletionProtection: false, ApplyImmediately: true,
  }));

  const all = await c.rds.send(new DescribeDBInstancesCommand({}));
  const leftovers = (all.DBInstances ?? []).filter((i) => i.DBInstanceIdentifier?.startsWith(RESTORED_PREFIX));
  for (const i of leftovers) console.log(`Leftover restored instance, delete it yourself: ${i.DBInstanceIdentifier}`);
  console.log('Done. Wait a minute, then run: npm run destroy');
}
main().catch((e) => { console.error((e as Error).message); process.exitCode = 1; });
