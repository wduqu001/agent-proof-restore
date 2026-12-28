import { App } from 'aws-cdk-lib';
import { Match, Template } from 'aws-cdk-lib/assertions';
import { describe, expect, it } from 'vitest';
import { ProofStack } from '../lib/proof-stack';

const t = Template.fromStack(new ProofStack(new App(), 'Test'));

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
