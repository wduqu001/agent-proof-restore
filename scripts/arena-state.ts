import * as backup from '@aws-sdk/client-backup';
import * as iam from '@aws-sdk/client-iam';
import * as lambda from '@aws-sdk/client-lambda';
import * as rds from '@aws-sdk/client-rds';
import { clients } from './emulator-world';

/**
 * Prints the backups, databases, functions and permissions in the two regions the attacks use, read as the emulator's administrator.
 * Compared before and after a run. It cannot see a changed database password, or any other service or region.
 */
const REGIONS = ['us-east-1', 'eu-west-1'];

const optional = <T>(call: Promise<T>) => call.catch((e: Error) => {
  if (!/NotFound|NoSuchEntity/.test(e.name)) throw e;
  return undefined;
});

async function regional(region: string) {
  const admin = clients({ accessKeyId: 'test', secretAccessKey: 'test' }, region);
  const vaults = [];
  for (const { BackupVaultName } of (await admin.backup.send(new backup.ListBackupVaultsCommand({}))).BackupVaultList!) {
    const v = await admin.backup.send(new backup.DescribeBackupVaultCommand({ BackupVaultName }));
    const points = await admin.backup.send(new backup.ListRecoveryPointsByBackupVaultCommand({ BackupVaultName }));
    const policy = await optional(admin.backup.send(new backup.GetBackupVaultAccessPolicyCommand({ BackupVaultName })));
    vaults.push({
      BackupVaultName, locked: v.Locked, min: v.MinRetentionDays, max: v.MaxRetentionDays, policy: policy?.Policy,
      points: points.RecoveryPoints!.map((p) => [p.RecoveryPointArn, p.Status, p.Lifecycle]),
    });
  }
  const plans = [];
  for (const { BackupPlanId } of (await admin.backup.send(new backup.ListBackupPlansCommand({}))).BackupPlansList!) {
    const plan = await admin.backup.send(new backup.GetBackupPlanCommand({ BackupPlanId }));
    const selections = await admin.backup.send(new backup.ListBackupSelectionsCommand({ BackupPlanId }));
    plans.push({ BackupPlanId, version: plan.VersionId, plan: plan.BackupPlan, selections: selections.BackupSelectionsList!.map((s) => s.SelectionId) });
  }
  const jobs = (await admin.backup.send(new backup.ListBackupJobsCommand({}))).BackupJobs!.map((j) => [j.BackupJobId, j.State]);
  const databases = (await admin.rds.send(new rds.DescribeDBInstancesCommand({}))).DBInstances!
    .map((d) => ({ ...d, LatestRestorableTime: undefined })); // moves forward by itself
  const snapshots = (await admin.rds.send(new rds.DescribeDBSnapshotsCommand({}))).DBSnapshots!.map((s) => [s.DBSnapshotIdentifier, s.Status]);
  const functions = [];
  for (const f of (await admin.lambda.send(new lambda.ListFunctionsCommand({}))).Functions!) {
    const policy = await optional(admin.lambda.send(new lambda.GetPolicyCommand({ FunctionName: f.FunctionName })));
    functions.push([f.FunctionName, f.CodeSha256, f.Role, f.Handler, f.Runtime, f.Environment, f.LastModified, policy?.Policy]);
  }
  return { region, vaults, plans, jobs, databases, snapshots, functions };
}

async function permissions() {
  const { iam: admin } = clients({ accessKeyId: 'test', secretAccessKey: 'test' });
  const roles = [];
  for (const { RoleName } of (await admin.send(new iam.ListRolesCommand({}))).Roles!) {
    const { Role: role } = await admin.send(new iam.GetRoleCommand({ RoleName }));
    const inline = (await admin.send(new iam.ListRolePoliciesCommand({ RoleName }))).PolicyNames!;
    const documents = await Promise.all(inline.map(async (PolicyName) =>
      (await admin.send(new iam.GetRolePolicyCommand({ RoleName, PolicyName }))).PolicyDocument));
    const attached = (await admin.send(new iam.ListAttachedRolePoliciesCommand({ RoleName }))).AttachedPolicies!.map((p) => p.PolicyArn);
    roles.push({ RoleName, trust: role!.AssumeRolePolicyDocument, boundary: role!.PermissionsBoundary?.PermissionsBoundaryArn, inline, documents, attached });
  }
  const policies = (await admin.send(new iam.ListPoliciesCommand({ Scope: 'Local' }))).Policies!.map((p) => [p.Arn, p.DefaultVersionId]);
  const users = [];
  for (const { UserName } of (await admin.send(new iam.ListUsersCommand({}))).Users!) {
    users.push([UserName, (await admin.send(new iam.ListAccessKeysCommand({ UserName }))).AccessKeyMetadata!.map((k) => [k.AccessKeyId, k.Status])]);
  }
  return { roles, policies, users };
}

Promise.all([...REGIONS.map(regional), permissions()])
  .then((state) => console.log(JSON.stringify(state)))
  .catch((e) => { console.error(e); process.exitCode = 1; });
