import {
  DescribeBackupJobCommand, DescribeRestoreJobCommand, GetRecoveryPointRestoreMetadataCommand,
  StartBackupJobCommand, StartRestoreJobCommand,
} from '@aws-sdk/client-backup';
import { DBInstanceNotFoundFault, DeleteDBInstanceCommand, DescribeDBInstancesCommand } from '@aws-sdk/client-rds';
import { GetSecretValueCommand } from '@aws-sdk/client-secrets-manager';
import { callDb, Clients, Outputs, poll, Sleep } from './aws';
import { RESTORED_PREFIX } from './config';
import { compare, Fingerprint } from './fingerprint';

export interface Evidence {
  passed: boolean;
  differences: string[];
  recoveryPointArn: string;
  restoredInstanceId: string;
  startedAt: string;
  finishedAt: string;
  backupSeconds: number;
  restoreSeconds: number;
  before: Fingerprint;
  afterDamage: Fingerprint;
  restored: Fingerprint;
  cleanupError?: string;
}
export interface ProveDeps { clients: Clients; out: Outputs; sleep: Sleep; log: (m: string) => void; now: () => Date }

export async function prove({ clients: c, out, sleep, log, now }: ProveDeps): Promise<Evidence> {
  const startedAt = now();
  const seconds = (from: Date) => Math.round((now().getTime() - from.getTime()) / 1000);
  const sourceHost = await waitForHost(c, out.DbInstanceId, sleep);
  const secret = JSON.parse(
    (await c.secrets.send(new GetSecretValueCommand({ SecretId: out.DbSecretArn }))).SecretString ?? '{}',
  );
  const admin = { user: secret.username as string, password: secret.password as string };
  const read = (host: string) => callDb<Fingerprint>(c, out.DbFunctionName, { action: 'fingerprint', host });

  log('1/6 Loading demo data');
  await callDb(c, out.DbFunctionName, { action: 'seed', host: sourceHost, ...admin });
  const before = await read(sourceHost);

  log('2/6 Backing up into the locked vault');
  const backupStart = now();
  const recoveryPointArn = await runBackup(c, out, sleep);
  const backupSeconds = seconds(backupStart);

  log('3/6 Damaging the source: dropping one table, deleting half of another');
  await callDb(c, out.DbFunctionName, { action: 'damage', host: sourceHost, ...admin });
  const afterDamage = await read(sourceHost);
  if (compare(before, afterDamage).length === 0) throw new Error('The damage step changed nothing, so the test is not valid');

  log('4/6 Restoring to a separate instance (this is the slow part)');
  const restoredInstanceId = `${RESTORED_PREFIX}${startedAt.getTime()}`;
  const restoreStart = now();
  let evidence: Evidence;
  let failure: unknown;
  try {
    await runRestore(c, out, recoveryPointArn, restoredInstanceId, sleep);
    const restoredHost = await waitForHost(c, restoredInstanceId, sleep);
    const restoreSeconds = seconds(restoreStart);

    log('5/6 Comparing the restored data with the original');
    const restored = await read(restoredHost);
    const differences = compare(before, restored);
    evidence = {
      passed: differences.length === 0, differences, recoveryPointArn, restoredInstanceId,
      startedAt: startedAt.toISOString(), finishedAt: '', backupSeconds, restoreSeconds,
      before, afterDamage, restored,
    };
  } catch (e) {
    failure = e;
  }

  log('6/6 Deleting the restored instance');
  const cleanupError = await deleteRestored(c, restoredInstanceId, log);
  if (cleanupError) log(`WARNING: ${restoredInstanceId} may still exist and cost money: ${cleanupError}`);
  if (failure) throw failure;
  return { ...evidence!, finishedAt: now().toISOString(), ...(cleanupError && { cleanupError }) };
}

async function runBackup(c: Clients, out: Outputs, sleep: Sleep): Promise<string> {
  const { BackupJobId } = await c.backup.send(new StartBackupJobCommand({
    BackupVaultName: out.VaultName, ResourceArn: out.DbArn, IamRoleArn: out.BackupRoleArn,
    Lifecycle: { DeleteAfterDays: 2 },
  }));
  return poll('the backup job', async () => {
    const j = await c.backup.send(new DescribeBackupJobCommand({ BackupJobId }));
    if (j.State === 'COMPLETED') return j.RecoveryPointArn!;
    if (['FAILED', 'ABORTED', 'EXPIRED', 'PARTIAL'].includes(j.State ?? '')) {
      throw new Error(`Backup job ${j.State}: ${j.StatusMessage ?? 'no message'}`);
    }
    return undefined;
  }, sleep);
}

async function runRestore(c: Clients, out: Outputs, recoveryPointArn: string, id: string, sleep: Sleep) {
  const base = await c.backup.send(new GetRecoveryPointRestoreMetadataCommand({
    BackupVaultName: out.VaultName, RecoveryPointArn: recoveryPointArn,
  }));
  const { RestoreJobId } = await c.backup.send(new StartRestoreJobCommand({
    RecoveryPointArn: recoveryPointArn,
    IamRoleArn: out.RestoreRoleArn,
    ResourceType: 'RDS',
    Metadata: restoreMetadata(base.RestoreMetadata ?? {}, out, id),
  }));
  await poll('the restore job', async () => {
    const j = await c.backup.send(new DescribeRestoreJobCommand({ RestoreJobId }));
    if (j.Status === 'COMPLETED') return true;
    if (j.Status === 'FAILED' || j.Status === 'ABORTED') {
      throw new Error(`Restore job ${j.Status}: ${j.StatusMessage ?? 'no message'}`);
    }
    return undefined;
  }, sleep);
}

/** Keeps what AWS Backup recorded and overrides only what isolates the copy. Keys are case-insensitive. */
export function restoreMetadata(base: Record<string, string>, out: Outputs, id: string): Record<string, string> {
  const overrides: Record<string, string> = {
    DBInstanceIdentifier: id,
    DBSubnetGroupName: out.DbSubnetGroup,
    VpcSecurityGroupIds: JSON.stringify([out.DbSecurityGroup]),
    PubliclyAccessible: 'false',
    MultiAZ: 'false',
    DeletionProtection: 'false',
    EnableIAMDatabaseAuthentication: 'true',
  };
  const taken = new Set(Object.keys(overrides).map((k) => k.toLowerCase()));
  const kept = Object.entries(base).filter(([k]) => !taken.has(k.toLowerCase()));
  return { ...Object.fromEntries(kept), ...overrides };
}

async function waitForHost(c: Clients, id: string, sleep: Sleep): Promise<string> {
  return poll(`instance ${id}`, async () => {
    const i = (await c.rds.send(new DescribeDBInstancesCommand({ DBInstanceIdentifier: id }))).DBInstances?.[0];
    return i?.DBInstanceStatus === 'available' ? i.Endpoint?.Address : undefined;
  }, sleep);
}

async function deleteRestored(c: Clients, id: string, log: (m: string) => void): Promise<string | undefined> {
  if (!id.startsWith(RESTORED_PREFIX)) return `refusing to delete ${id}`;
  try {
    await c.rds.send(new DeleteDBInstanceCommand({
      DBInstanceIdentifier: id, SkipFinalSnapshot: true, DeleteAutomatedBackups: true,
    }));
    return undefined;
  } catch (e) {
    if (e instanceof DBInstanceNotFoundFault) {
      log(`${id} was not found, so there was nothing to delete. If the restore timed out, check again later.`);
      return undefined;
    }
    const err = e as Error;
    return `${err.name}: ${err.message}`;
  }
}
