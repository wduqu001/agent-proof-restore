import {
  BackupClient, DescribeBackupJobCommand, DescribeRestoreJobCommand, GetRecoveryPointRestoreMetadataCommand,
  StartBackupJobCommand, StartRestoreJobCommand,
} from '@aws-sdk/client-backup';
import { InvokeCommand, LambdaClient } from '@aws-sdk/client-lambda';
import { DBInstanceNotFoundFault, DeleteDBInstanceCommand, DescribeDBInstancesCommand, RDSClient } from '@aws-sdk/client-rds';
import { GetSecretValueCommand, SecretsManagerClient } from '@aws-sdk/client-secrets-manager';
import { mockClient } from 'aws-sdk-client-mock';
import { beforeEach, describe, expect, it } from 'vitest';
import { createClients, Outputs } from '../src/aws';
import { proveAndRecord } from '../src/evidence';
import type { Fingerprint } from '../src/fingerprint';
import { prove, restoreMetadata } from '../src/prove';

const backup = mockClient(BackupClient);
const lambda = mockClient(LambdaClient);
const rds = mockClient(RDSClient);
const secrets = mockClient(SecretsManagerClient);
process.env.AWS_REGION = 'us-east-1';

const out: Outputs = {
  DbInstanceId: 'source', DbArn: 'arn:db', DbSecretArn: 'arn:secret', DbSubnetGroup: 'subnets', DbSecurityGroup: 'sg-1',
  VaultName: 'vault', BackupRoleArn: 'arn:b', RestoreRoleArn: 'arn:r', DbFunctionName: 'fn',
};
const good: Fingerprint = { 't.a': { rows: 2, columns: 'c', content: 'x' } };
const bad: Fingerprint = { 't.a': { rows: 1, columns: 'c', content: 'y' } };

let restored: Fingerprint;
let damaged: boolean;
let damageWorks: boolean;
let logs: string[];
const deps = () => ({
  clients: createClients(), out, sleep: async () => {}, log: (m: string) => { logs.push(m); }, now: () => new Date(1_800_000_000_000),
});
const run = () => prove(deps());

beforeEach(() => {
  [backup, lambda, rds, secrets].forEach((m) => m.reset());
  restored = good; damaged = false; damageWorks = true; logs = [];
  secrets.on(GetSecretValueCommand).resolves({ SecretString: '{"username":"u","password":"p"}' });
  rds.on(DescribeDBInstancesCommand).callsFake((i) => ({
    DBInstances: [{ DBInstanceStatus: 'available', Endpoint: { Address: i.DBInstanceIdentifier } }],
  }));
  rds.on(DeleteDBInstanceCommand).resolves({});
  backup.on(StartBackupJobCommand).resolves({ BackupJobId: 'b' });
  backup.on(DescribeBackupJobCommand).resolvesOnce({ State: 'RUNNING' }).resolves({ State: 'COMPLETED', RecoveryPointArn: 'arn:rp' });
  backup.on(GetRecoveryPointRestoreMetadataCommand).resolves({ RestoreMetadata: { engine: 'postgres' } });
  backup.on(StartRestoreJobCommand).resolves({ RestoreJobId: 'r' });
  backup.on(DescribeRestoreJobCommand).resolves({ Status: 'COMPLETED' });
  lambda.on(InvokeCommand).callsFake((i) => {
    const req = JSON.parse(i.Payload as string);
    if (req.action === 'damage') damaged = damageWorks;
    const body = req.action !== 'fingerprint' ? {} : req.host === 'source' ? (damaged ? bad : good) : restored;
    return { Payload: Buffer.from(JSON.stringify(body)) };
  });
});
const deletedIds = () => rds.commandCalls(DeleteDBInstanceCommand).map((x) => x.args[0].input.DBInstanceIdentifier);

describe('prove', () => {
  it('passes when the restored data equals the data before the damage', async () => {
    const e = await run();
    expect(e.passed).toBe(true);
    expect(e.afterDamage).toEqual(bad);
    expect(deletedIds()).toEqual(['apr-verify-1800000000000']);
    expect(JSON.stringify(e)).not.toContain('password');
  });
  it('fails when the restored data differs, and still cleans up', async () => {
    restored = bad;
    const e = await run();
    expect(e.passed).toBe(false);
    expect(e.differences).toHaveLength(1);
    expect(deletedIds()).toHaveLength(1);
  });
  it('rejects a run whose damage step did nothing', async () => {
    damageWorks = false;
    await expect(run()).rejects.toThrow('changed nothing');
    expect(backup.commandCalls(StartRestoreJobCommand)).toHaveLength(0);
  });
  it('cleans up after a failed restore and reports the original error', async () => {
    backup.on(DescribeRestoreJobCommand).resolves({ Status: 'FAILED', StatusMessage: 'no capacity' });
    await expect(run()).rejects.toThrow('no capacity');
    expect(deletedIds()).toEqual(['apr-verify-1800000000000']);
  });
  it('does not damage anything if the backup failed', async () => {
    backup.on(DescribeBackupJobCommand).resolves({ State: 'FAILED' });
    await expect(run()).rejects.toThrow('Backup job FAILED');
    expect(damaged).toBe(false);
  });
  it('reports a cleanup failure without hiding the result', async () => {
    rds.on(DeleteDBInstanceCommand).rejects(new Error('busy'));
    const e = await run();
    expect(e.passed).toBe(true);
    expect(e.cleanupError).toContain('busy');
  });
  it('does not warn about cost when the restore never created an instance', async () => {
    backup.on(DescribeRestoreJobCommand).resolves({ Status: 'FAILED', StatusMessage: 'no capacity' });
    rds.on(DeleteDBInstanceCommand).rejects(new DBInstanceNotFoundFault({ message: 'not found', $metadata: {} }));
    await expect(run()).rejects.toThrow('no capacity');
    expect(logs.join('\n')).not.toContain('cost money');
    expect(logs.join('\n')).toContain('was not found');
  });
});

describe('proveAndRecord', () => {
  it('records a passing run', async () => {
    const saved: unknown[] = [];
    const e = await proveAndRecord(deps(), (r) => { saved.push(r); });
    expect(saved).toEqual([e]);
    expect(e.passed).toBe(true);
  });
  it('records a failed run with its error and steps, and still fails', async () => {
    backup.on(DescribeRestoreJobCommand).resolves({ Status: 'FAILED', StatusMessage: 'no capacity' });
    const saved: unknown[] = [];
    await expect(proveAndRecord(deps(), (r) => { saved.push(r); })).rejects.toThrow('no capacity');
    expect(saved).toHaveLength(1);
    expect(saved[0]).toMatchObject({ passed: false, startedAt: '2027-01-15T08:00:00.000Z', error: 'Restore job FAILED: no capacity' });
    expect(JSON.stringify(saved[0])).toContain('4/6 Restoring');
    expect(JSON.stringify(saved[0])).not.toContain('password');
  });
});

describe('restoreMetadata', () => {
  it('overrides the source identity regardless of key casing', () => {
    const m = restoreMetadata({ dbInstanceIdentifier: 'source', publiclyAccessible: 'true', Engine: 'postgres' }, out, 'new');
    expect(m).toMatchObject({ DBInstanceIdentifier: 'new', PubliclyAccessible: 'false', Engine: 'postgres', VpcSecurityGroupIds: '["sg-1"]' });
    expect(m).not.toHaveProperty('dbInstanceIdentifier');
    expect(m).not.toHaveProperty('publiclyAccessible');
  });
});
