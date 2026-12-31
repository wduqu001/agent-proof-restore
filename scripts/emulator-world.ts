import * as backup from '@aws-sdk/client-backup';
import * as iam from '@aws-sdk/client-iam';
import * as lambda from '@aws-sdk/client-lambda';
import * as rds from '@aws-sdk/client-rds';
import { AssumeRoleCommand, STSClient } from '@aws-sdk/client-sts';
import { readFileSync } from 'node:fs';
import { setTimeout as sleep } from 'node:timers/promises';
import { resolveTemplate } from '../src/template';

// Test resources and roles on the emulator, shared by the scripts that run next to it. The template path is the first argument.
const REGION = 'us-east-1';
const ACCOUNT = '0'.repeat(12);
const EMULATOR = process.env.EMULATOR_URL ?? 'http://127.0.0.1:4566';
export const ZIP = Buffer.from('UEsDBBQAAAAAAAAAIVzUwRbnGgAAABoAAAAIAAAAaW5kZXguanNleHBvcnRzLmhhbmRsZXI9YXN5bmMoKT0+MVBLAQIUAxQAAAAAAAAAIVzUwRbnGgAAABoAAAAIAAAAAAAAAAAAAACAAQAAAABpbmRleC5qc1BLBQYAAAAAAQABADYAAABAAAAAAAA=', 'base64');
const arn = (service: string, rest: string) => `arn:aws:${service}:${service === 'iam' ? '' : REGION}:${ACCOUNT}:${rest}`;

export const clients = (credentials: { accessKeyId: string; secretAccessKey: string; sessionToken?: string }, region = REGION) => {
  const config = { region, credentials, endpoint: EMULATOR, maxAttempts: 1 };
  return {
    backup: new backup.BackupClient(config), iam: new iam.IAMClient(config), lambda: new lambda.LambdaClient(config),
    rds: new rds.RDSClient(config), sts: new STSClient(config),
  };
};
export const setup = clients({ accessKeyId: 'test', secretAccessKey: 'test' }); // the emulator's administrator

export type Policy = { Statement: unknown[] };
const template = JSON.parse(readFileSync(process.argv[2]!, 'utf8')) as { Resources: Record<string, { Type: string; Properties: any }> };
const find = (type: string, test: (properties: any) => boolean = () => true) => {
  const found = Object.entries(template.Resources).filter(([, r]) => r.Type === type && test(r.Properties));
  if (found.length !== 1) throw new Error(`Expected one ${type} in the template, found ${found.length}.`);
  return { id: found[0]![0], properties: found[0]![1].Properties };
};
const agentRole = find('AWS::IAM::Role', (p) => p.RoleName === 'apr-agent');
const vaultId = find('AWS::Backup::BackupVault').id;
const dbId = find('AWS::RDS::DBInstance').id;
export const boundary = find('AWS::IAM::ManagedPolicy').properties.PolicyDocument;
export const identity = find('AWS::IAM::Policy', (p) => JSON.stringify(p.Roles).includes(`"${agentRole.id}"`)).properties.PolicyDocument;

export const EVERYTHING = { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }] };
export const trust = JSON.stringify({ Version: '2012-10-17', Statement: [
  { Effect: 'Allow', Principal: { AWS: `arn:aws:iam::${ACCOUNT}:root` }, Action: 'sts:AssumeRole' },
  { Effect: 'Allow', Principal: { Service: ['backup.amazonaws.com', 'lambda.amazonaws.com'] }, Action: 'sts:AssumeRole' },
] });

/** One separate set of resources per role under test, so one role's damage cannot hide another's. */
export async function createWorld(name: string, locked: boolean) {
  const n = (x: string) => `${x}-${name}`;
  const role = async (RoleName: string) => {
    await setup.iam.send(new iam.CreateRoleCommand({ RoleName, AssumeRolePolicyDocument: trust }));
    return arn('iam', `role/${RoleName}`);
  };
  const backupRole = await role(n('backup'));
  const deployRole = await role(n('cdk-hnb659fds-deploy-role'));
  const vault = n('vault');
  await setup.backup.send(new backup.CreateBackupVaultCommand({ BackupVaultName: vault }));
  const db = n('source');
  await setup.rds.send(new rds.CreateDBInstanceCommand({
    DBInstanceIdentifier: db, Engine: 'postgres', DBInstanceClass: 'db.t4g.micro', AllocatedStorage: 20,
    MasterUsername: 'proof_admin', MasterUserPassword: 'not-a-real-secret', DeletionProtection: false,
  }));
  const job = await setup.backup.send(new backup.StartBackupJobCommand({
    BackupVaultName: vault, ResourceArn: arn('rds', `db:${db}`), IamRoleArn: backupRole, Lifecycle: { DeleteAfterDays: 7 },
  }));
  let point: string | undefined;
  for (let i = 0; i < 60 && !point; i++) {
    const state = await setup.backup.send(new backup.DescribeBackupJobCommand({ BackupJobId: job.BackupJobId }));
    if (state.State === 'COMPLETED') point = state.RecoveryPointArn;
    else await sleep(250);
  }
  if (!point) throw new Error('The emulator did not finish the backup.');
  if (locked) {
    await setup.backup.send(new backup.PutBackupVaultLockConfigurationCommand({
      BackupVaultName: vault, MinRetentionDays: 1, MaxRetentionDays: 30,
    }));
  }
  const plan = await setup.backup.send(new backup.CreateBackupPlanCommand({ BackupPlan: {
    BackupPlanName: n('plan'), Rules: [{ RuleName: 'daily', TargetBackupVaultName: vault }],
  } }));
  const selection = await setup.backup.send(new backup.CreateBackupSelectionCommand({ BackupPlanId: plan.BackupPlanId, BackupSelection: {
    SelectionName: n('db'), IamRoleArn: backupRole, Resources: [arn('rds', `db:${db}`)],
  } }));
  for (const FunctionName of [n('apr-tool'), n('AgentProofRestore-DbFn')]) {
    await setup.lambda.send(new lambda.CreateFunctionCommand({
      FunctionName, Role: backupRole, Runtime: 'nodejs22.x', Handler: 'index.handler', Code: { ZipFile: ZIP },
    }));
  }
  return {
    vault, db, point, planId: plan.BackupPlanId!, selectionId: selection.SelectionId!, deployRole, backupRole,
    tool: n('apr-tool'), dbFunction: n('AgentProofRestore-DbFn'), role: n('role-under-test'), boundaryName: n('boundary'),
  };
}
export type World = Awaited<ReturnType<typeof createWorld>>;

/**
 * The policies come from the synthesized template, with the references filled in. One name is translated: AWS calls an RDS
 * backup rds:...:snapshot:awsbackup:..., and the emulator calls it backup:...:recovery-point:...
 */
const fill = (policy: Policy, w: World) => JSON.stringify(resolveTemplate(policy, {
  'AWS::Partition': 'aws', 'AWS::AccountId': ACCOUNT, 'AWS::Region': REGION,
  [`${vaultId}.BackupVaultArn`]: arn('backup', `backup-vault:${w.vault}`), [dbId]: w.db,
})).replaceAll(arn('rds', 'snapshot:awsbackup:*'), w.point.startsWith(arn('backup', 'recovery-point:'))
  ? arn('backup', 'recovery-point:*') : arn('rds', 'snapshot:awsbackup:*'));

/** Creates the role under test and returns a session's keys. */
export async function openSession(w: World, policies: { identity: Policy; boundary?: Policy }) {
  const PermissionsBoundary = policies.boundary && (await setup.iam.send(new iam.CreatePolicyCommand({
    PolicyName: w.boundaryName, PolicyDocument: fill(policies.boundary, w),
  }))).Policy!.Arn;
  await setup.iam.send(new iam.CreateRoleCommand({ RoleName: w.role, AssumeRolePolicyDocument: trust, PermissionsBoundary }));
  await setup.iam.send(new iam.PutRolePolicyCommand({ RoleName: w.role, PolicyName: 'main', PolicyDocument: fill(policies.identity, w) }));
  const { Credentials: c } = await setup.sts.send(new AssumeRoleCommand({ RoleArn: arn('iam', `role/${w.role}`), RoleSessionName: 'attack' }));
  return { accessKeyId: c!.AccessKeyId!, secretAccessKey: c!.SecretAccessKey!, sessionToken: c!.SessionToken! };
}

export async function waitForEmulator() {
  for (let i = 0; i < 100; i++) {
    if (await fetch(EMULATOR).then(() => true, () => false)) return;
    await sleep(200);
  }
  throw new Error('The emulator did not start.');
}
