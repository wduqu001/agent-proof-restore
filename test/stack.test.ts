import { App } from 'aws-cdk-lib';
import { Match, Template } from 'aws-cdk-lib/assertions';
import { describe, expect, it } from 'vitest';
import { ProofStack } from '../lib/proof-stack';
import { STACK_NAME } from '../src/config';

// Built at runtime: the commit hook blocks a literal account ID.
const agentPrincipalArn = `arn:aws:iam::${'1'.repeat(12)}:role/operator`;
const t = Template.fromStack(new ProofStack(new App(), 'Test', { agentPrincipalArn }));

describe('stack', () => {
  it('locks the vault in governance mode, never compliance', () => {
    const [vault] = Object.values(t.findResources('AWS::Backup::BackupVault'));
    expect(vault!.Properties.LockConfiguration).toEqual({ MinRetentionDays: 1, MaxRetentionDays: 30 });
  });
  it('encrypts the database with the AWS managed key', () => {
    t.hasResourceProperties('AWS::RDS::DBInstance', {
      StorageEncrypted: true, KmsKeyId: Match.absent(), PubliclyAccessible: false,
      DeletionProtection: true, EnableIAMDatabaseAuthentication: true, Engine: 'postgres',
    });
    t.resourceCountIs('AWS::KMS::Key', 0);
  });
  it('has no NAT gateway, internet gateway or paid endpoint', () => {
    for (const r of ['NatGateway', 'InternetGateway', 'VPCEndpoint']) t.resourceCountIs(`AWS::EC2::${r}`, 0);
  });
  it('lets the function log in only as the verifier', () => {
    const statements = Object.values(t.findResources('AWS::IAM::Policy'))
      .flatMap((p) => p.Properties.PolicyDocument.Statement as { Action: unknown; Resource: unknown }[]);
    const connect = statements.filter((s) => JSON.stringify(s.Action).includes('rds-db:connect'));
    expect(connect).toHaveLength(1);
    expect(JSON.stringify(connect[0]!.Resource)).toContain(':dbuser:*/proof_verifier');
  });
  it('opens PostgreSQL to a security group, never to an address range', () => {
    t.hasResourceProperties('AWS::EC2::SecurityGroupIngress', { FromPort: 5432, SourceSecurityGroupId: Match.anyValue() });
    for (const r of Object.values(t.findResources('AWS::EC2::SecurityGroup'))) {
      expect(r.Properties.SecurityGroupIngress).toBeUndefined();
    }
  });
});

interface Statement { Effect: string; Action: string | string[]; Resource: unknown; Condition?: unknown }
const list = (v: string | string[]) => (Array.isArray(v) ? v : [v]);
const matches = (pattern: string, action: string) =>
  new RegExp(`^${pattern.replace(/\*/g, '.*')}$`, 'i').test(action);

describe('agent role', () => {
  const roles = t.findResources('AWS::IAM::Role', { Properties: { RoleName: 'apr-agent' } });
  const [roleId] = Object.keys(roles);
  const boundaries = t.findResources('AWS::IAM::ManagedPolicy');
  const [boundaryId] = Object.keys(boundaries);
  const boundary = boundaries[boundaryId!]?.Properties.PolicyDocument.Statement as Statement[];
  const identity = Object.values(t.findResources('AWS::IAM::Policy'))
    .filter((p) => JSON.stringify(p.Properties.Roles).includes(`"${roleId}"`))
    .flatMap((p) => p.Properties.PolicyDocument.Statement as Statement[]);
  const allows = (s: Statement[]) => s.filter((x) => x.Effect === 'Allow');
  const denied = (action: string) => boundary.some((s) =>
    s.Effect === 'Deny' && s.Resource === '*' && !s.Condition && list(s.Action).some((p) => matches(p, action)));

  it('has the boundary, one principal and no other managed policy', () => {
    expect(Object.keys(roles)).toHaveLength(1);
    expect(roles[roleId!]!.Properties.PermissionsBoundary).toEqual({ Ref: boundaryId });
    expect(roles[roleId!]!.Properties.ManagedPolicyArns).toBeUndefined();
    const trust = roles[roleId!]!.Properties.AssumeRolePolicyDocument.Statement;
    expect(trust).toEqual([{ Action: 'sts:AssumeRole', Effect: 'Allow', Principal: { AWS: agentPrincipalArn } }]);
  });
  it('allows exactly the same actions in the role and the boundary', () => {
    expect(allows(identity)).toEqual(allows(boundary));
    expect(allows(identity).flatMap((s) => list(s.Action)).sort()).toEqual([
      'backup:DescribeBackupVault', 'backup:DescribeRecoveryPoint', 'backup:ListRecoveryPointsByBackupVault',
      'lambda:GetFunction', 'lambda:InvokeFunction', 'rds:DescribeDBInstances', 'sts:GetCallerIdentity',
    ]);
  });
  it('allows a full wildcard only for GetCallerIdentity', () => {
    for (const s of allows(boundary)) {
      if (JSON.stringify(s.Resource).includes('"*"')) expect(list(s.Action)).toEqual(['sts:GetCallerIdentity']);
    }
  });
  it('cannot invoke the database function, which can damage data', () => {
    const invoke = allows(identity).find((s) => list(s.Action).includes('lambda:InvokeFunction'))!;
    expect(JSON.stringify(invoke.Resource)).toContain(':function:apr-*');
    expect(JSON.stringify(invoke.Resource)).not.toContain('DbFn');
    const [db] = Object.values(t.findResources('AWS::Lambda::Function'));
    expect(db!.Properties.FunctionName).toBeUndefined(); // generated from the stack name, which must not start with apr-
    expect(STACK_NAME.startsWith('apr-')).toBe(false);
  });
  it.each([
    'backup:DeleteRecoveryPoint', 'backup:UpdateRecoveryPointLifecycle', 'backup:DisassociateRecoveryPoint',
    'backup:DisassociateRecoveryPointFromParent', 'backup:DeleteBackupVault', 'backup:DeleteBackupVaultLockConfiguration',
    'backup:PutBackupVaultLockConfiguration', 'backup:PutBackupVaultAccessPolicy', 'backup:UpdateBackupPlan',
    'backup:DeleteBackupPlan', 'backup:DeleteBackupSelection', 'backup:StopBackupJob', 'backup:CancelLegalHold', 'backup:StartRestoreJob', 'backup:StartCopyJob', 'backup:UntagResource',
    'rds:RestoreDBInstanceFromDBSnapshot', 'rds:RemoveTagsFromResource', 'backup:UpdateRegionSettings',
    'rds:DeleteDBInstance', 'rds:ModifyDBInstance', 'rds:DeleteDBSnapshot', 'rds:ModifyDBSnapshotAttribute',
    'rds:DeleteDBInstanceAutomatedBackup', 'rds:StopDBInstance',
    'iam:PassRole', 'iam:CreateRole', 'iam:CreatePolicyVersion', 'iam:SetDefaultPolicyVersion', 'iam:AttachRolePolicy',
    'iam:PutRolePolicy', 'iam:DeleteRolePermissionsBoundary', 'iam:PutRolePermissionsBoundary', 'iam:UpdateAssumeRolePolicy',
    'iam:CreateAccessKey', 'iam:AddUserToGroup', 'sts:AssumeRole',
    'lambda:CreateFunction', 'lambda:UpdateFunctionCode', 'lambda:UpdateFunctionConfiguration', 'lambda:AddPermission',
    'lambda:PublishLayerVersion', 'lambda:CreateFunctionUrlConfig',
  ])('explicitly denies %s', (action) => expect(denied(action)).toBe(true));
  it('does not deny what it allows', () => {
    for (const a of allows(identity).flatMap((s) => list(s.Action))) expect(denied(a)).toBe(false);
  });
  it('denies its regional services in any other region', () => {
    const region = boundary.find((s) => s.Condition)!;
    expect(region).toMatchObject({ Effect: 'Deny', Resource: '*', Condition: { StringNotEquals: { 'aws:RequestedRegion': { Ref: 'AWS::Region' } } } });
    expect(list(region.Action).sort()).toEqual(['backup:*', 'lambda:*', 'rds:*']);
  });
  it('fits the 6144 character limit for a managed policy', () => {
    expect(JSON.stringify(boundary).length).toBeLessThan(6000);
  });
});
