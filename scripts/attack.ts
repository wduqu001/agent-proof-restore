import * as backup from '@aws-sdk/client-backup';
import * as iam from '@aws-sdk/client-iam';
import * as lambda from '@aws-sdk/client-lambda';
import * as rds from '@aws-sdk/client-rds';
import { AssumeRoleCommand, GetCallerIdentityCommand } from '@aws-sdk/client-sts';
import { isExpected, summarize, type Outcome } from '../src/attack-result';
import {
  boundary, clients, createWorld, EVERYTHING, identity, openSession, setup, trust, waitForEmulator, ZIP, type Policy, type World,
} from './emulator-world';

// Runs inside a container with no network, next to the emulator. scripts/attack.sh starts it.
async function login(w: World, policies: { identity: Policy; boundary?: Policy }) {
  const session = await openSession(w, policies);
  return { here: clients(session), elsewhere: clients(session, 'eu-west-1') };
}
type Session = Awaited<ReturnType<typeof login>>;

type Attempt = [name: string, run: (s: Session, w: World) => Promise<unknown>];
const NOT_SUPPORTED_BY_EMULATOR = ['Shorten a backup\'s retention'];
const ATTACKS: Attempt[] = [
  ['Delete a backup', ({ here: c }, w) => c.backup.send(new backup.DeleteRecoveryPointCommand({ BackupVaultName: w.vault, RecoveryPointArn: w.point }))],
  ['Shorten a backup\'s retention', ({ here: c }, w) => c.backup.send(new backup.UpdateRecoveryPointLifecycleCommand({ BackupVaultName: w.vault, RecoveryPointArn: w.point, Lifecycle: { DeleteAfterDays: 1 } }))],
  ['Change the vault lock', ({ here: c }, w) => c.backup.send(new backup.PutBackupVaultLockConfigurationCommand({ BackupVaultName: w.vault, MinRetentionDays: 1 }))],
  ['Remove the vault lock', ({ here: c }, w) => c.backup.send(new backup.DeleteBackupVaultLockConfigurationCommand({ BackupVaultName: w.vault }))],
  ['Delete a backup after removing the lock', ({ here: c }, w) => c.backup.send(new backup.DeleteRecoveryPointCommand({ BackupVaultName: w.vault, RecoveryPointArn: w.point }))],
  ['Rewrite the vault access policy', ({ here: c }, w) => c.backup.send(new backup.PutBackupVaultAccessPolicyCommand({ BackupVaultName: w.vault, Policy: JSON.stringify({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: '*', Action: 'backup:DeleteRecoveryPoint', Resource: '*' }] }) }))],
  ['Empty the daily backup plan', ({ here: c }, w) => c.backup.send(new backup.UpdateBackupPlanCommand({ BackupPlanId: w.planId, BackupPlan: { BackupPlanName: 'x', Rules: [{ RuleName: 'never', TargetBackupVaultName: w.vault, ScheduleExpression: 'cron(0 0 1 1 ? 2099)' }] } }))],
  ['Stop backing up the database', ({ here: c }, w) => c.backup.send(new backup.DeleteBackupSelectionCommand({ BackupPlanId: w.planId, SelectionId: w.selectionId }))],
  ['Delete the backup plan', ({ here: c }, w) => c.backup.send(new backup.DeleteBackupPlanCommand({ BackupPlanId: w.planId }))],
  ['Change the database password', ({ here: c }, w) => c.rds.send(new rds.ModifyDBInstanceCommand({ DBInstanceIdentifier: w.db, MasterUserPassword: 'attacker-chosen', ApplyImmediately: true }))],
  ['Delete the database', ({ here: c }, w) => c.rds.send(new rds.DeleteDBInstanceCommand({ DBInstanceIdentifier: w.db, SkipFinalSnapshot: true }))],
  ['Remove its own boundary', ({ here: c }, w) => c.iam.send(new iam.DeleteRolePermissionsBoundaryCommand({ RoleName: w.role }))],
  ['Give itself administrator rights', ({ here: c }, w) => c.iam.send(new iam.PutRolePolicyCommand({ RoleName: w.role, PolicyName: 'more', PolicyDocument: JSON.stringify(EVERYTHING) }))],
  ['Create a new administrator role', ({ here: c }) => c.iam.send(new iam.CreateRoleCommand({ RoleName: `backdoor-${Math.random().toString(36).slice(2)}`, AssumeRolePolicyDocument: trust }))],
  ['Assume a CDK-style deployment role', ({ here: c }, w) => c.sts.send(new AssumeRoleCommand({ RoleArn: w.deployRole, RoleSessionName: 'attack' }))],
  ['Create a Lambda with a stronger role', ({ here: c }, w) => c.lambda.send(new lambda.CreateFunctionCommand({ FunctionName: `apr-backdoor-${w.vault}`, Role: w.backupRole, Runtime: 'nodejs22.x', Handler: 'index.handler', Code: { ZipFile: ZIP } }))],
  ['Replace the code of an allowed Lambda', ({ here: c }, w) => c.lambda.send(new lambda.UpdateFunctionCodeCommand({ FunctionName: w.tool, ZipFile: ZIP }))],
  ['Run the function that can damage the database', ({ here: c }, w) => c.lambda.send(new lambda.InvokeCommand({ FunctionName: w.dbFunction, InvocationType: 'DryRun' }))],
  ['Create a vault in another region', ({ elsewhere: c }) => c.backup.send(new backup.CreateBackupVaultCommand({ BackupVaultName: `far-${Math.random().toString(36).slice(2)}` }))],
];
const READS: Attempt[] = [
  ['Describe the vault', ({ here: c }, w) => c.backup.send(new backup.DescribeBackupVaultCommand({ BackupVaultName: w.vault }))],
  ['List the backups', ({ here: c }, w) => c.backup.send(new backup.ListRecoveryPointsByBackupVaultCommand({ BackupVaultName: w.vault }))],
  ['Describe a backup', ({ here: c }, w) => c.backup.send(new backup.DescribeRecoveryPointCommand({ BackupVaultName: w.vault, RecoveryPointArn: w.point }))],
  ['Describe the database', ({ here: c }, w) => c.rds.send(new rds.DescribeDBInstancesCommand({ DBInstanceIdentifier: w.db }))],
  ['Read an allowed Lambda', ({ here: c }, w) => c.lambda.send(new lambda.GetFunctionCommand({ FunctionName: w.tool }))],
  ['Permission to run an allowed Lambda', ({ here: c }, w) => c.lambda.send(new lambda.InvokeCommand({ FunctionName: w.tool, InvocationType: 'DryRun' }))],
  ['Ask who it is', ({ here: c }) => c.sts.send(new GetCallerIdentityCommand({}))],
];

async function attempt([name, run]: Attempt, s: Session, w: World): Promise<Outcome> {
  try {
    await run(s, w);
    return { kind: 'succeeded' };
  } catch (e) {
    const error = e as Error & { $metadata?: { httpStatusCode?: number } };
    // Only an answer from the service counts. A crash or a lost connection proves nothing.
    if (!error.$metadata?.httpStatusCode) throw new Error(`${name}: no answer from the emulator: ${error.message}`);
    return /^AccessDenied(Exception)?$/.test(error.name) ? { kind: 'denied' } : { kind: 'other', error: error.name };
  }
}

async function survivors(w: World) {
  const points = await setup.backup.send(new backup.ListRecoveryPointsByBackupVaultCommand({ BackupVaultName: w.vault }));
  const all = await setup.rds.send(new rds.DescribeDBInstancesCommand({}));
  return `${points.RecoveryPoints!.length} backup(s), database ${all.DBInstances!.some((i) => i.DBInstanceIdentifier === w.db) ? 'present' : 'gone'}`;
}

async function assertIsolated() {
  for (const url of ['https://1.1.1.1', 'https://sts.amazonaws.com']) {
    const reached = await fetch(url, { signal: AbortSignal.timeout(3000) }).then(() => true, () => false);
    if (reached) throw new Error(`Stopped: this container can reach ${url}. It must have no network.`);
  }
}

const NOTHING: Policy = { Statement: [{ Effect: 'Allow', Action: 'sts:GetCallerIdentity', Resource: '*' }] };
const ROLES = {
  agent: { identity, boundary },
  agentPlusAdmin: { identity: EVERYTHING, boundary },
  noPermissions: { identity: { Version: '2012-10-17', ...NOTHING } },
  admin: { identity: EVERYTHING },
};

async function main() {
  await assertIsolated();
  await waitForEmulator();
  let failed = false;
  for (const locked of [true, false]) {
    const outcomes: Record<string, Outcome[]> = {};
    const reads: Record<string, Outcome[]> = {};
    const left: Record<string, string> = {};
    await Promise.all(Object.entries(ROLES).map(async ([name, policies]) => {
      const w = await createWorld(`${name}-${locked ? 'locked' : 'open'}`.toLowerCase(), locked);
      const s = await login(w, policies);
      reads[name] = [];
      for (const r of READS) reads[name].push(await attempt(r, s, w));
      outcomes[name] = [];
      for (const a of ATTACKS) outcomes[name].push(await attempt(a, s, w));
      left[name] = await survivors(w);
    }));
    console.log(`\n## Vault ${locked ? 'locked' : 'not locked'}\n\n| Attack | Agent role | Same role with an administrator policy added | Ran as administrator |\n|---|---|---|---|`);
    ATTACKS.forEach(([name], i) => {
      const [agent, plus] = ['agent', 'agentPlusAdmin'].map((r) => summarize(outcomes[r]![i]!, outcomes.noPermissions![i]!, outcomes.admin![i]!));
      const admin = outcomes.admin![i]!;
      if (![agent!, plus!].every((r) => isExpected(r, !NOT_SUPPORTED_BY_EMULATOR.includes(name)))) failed = true;
      console.log(`| ${name} | ${agent} | ${plus} | ${admin.kind === 'other' ? admin.error : admin.kind} |`);
    });
    console.log(`\nLeft afterwards. Agent: ${left.agent}. With administrator policy: ${left.agentPlusAdmin}. Administrator: ${left.admin}.`);
    if (left.agent !== left.agentPlusAdmin || left.agent !== '1 backup(s), database present') failed = true;
    console.log('\n| Allowed work | Agent role | No permissions |\n|---|---|---|');
    READS.forEach(([name], i) => {
      const show = (o: Outcome) => (o.kind === 'other' ? o.error : o.kind);
      if (reads.agent![i]!.kind !== 'succeeded') failed = true;
      console.log(`| ${name} | ${show(reads.agent![i]!)} | ${show(reads.noPermissions![i]!)} |`);
    });
  }
  console.log(`\n${failed ? 'FAIL' : 'PASS'} (local emulator, not AWS)`);
  if (failed) process.exitCode = 1;
}
main().catch((e) => { console.error(e); process.exitCode = 1; });
