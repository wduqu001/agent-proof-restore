import { CfnOutput, Duration, RemovalPolicy, Stack, StackProps, Tags } from 'aws-cdk-lib';
import * as backup from 'aws-cdk-lib/aws-backup';
import * as ec2 from 'aws-cdk-lib/aws-ec2';
import * as events from 'aws-cdk-lib/aws-events';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import { NodejsFunction } from 'aws-cdk-lib/aws-lambda-nodejs';
import * as logs from 'aws-cdk-lib/aws-logs';
import * as rds from 'aws-cdk-lib/aws-rds';
import { Construct } from 'constructs';
import * as path from 'node:path';
import { AgentGuardrails } from './agent-guardrails';
import { DB_NAME, VERIFIER_USER } from '../src/config';

export interface ProofStackProps extends StackProps {
  /** Who may assume the agent role. */
  agentPrincipalArn: string;
}

export class ProofStack extends Stack {
  constructor(scope: Construct, id: string, props: ProofStackProps) {
    super(scope, id, props);
    Tags.of(this).add('Project', 'agent-proof-restore');

    // No NAT gateway and no VPC endpoints: nothing here needs the internet.
    const vpc = new ec2.Vpc(this, 'Vpc', {
      maxAzs: 2,
      natGateways: 0,
      subnetConfiguration: [{ name: 'isolated', subnetType: ec2.SubnetType.PRIVATE_ISOLATED, cidrMask: 26 }],
    });

    const lambdaSg = new ec2.SecurityGroup(this, 'LambdaSg', { vpc, allowAllOutbound: false });
    const dbSg = new ec2.SecurityGroup(this, 'DbSg', { vpc, allowAllOutbound: false });
    dbSg.addIngressRule(lambdaSg, ec2.Port.tcp(5432), 'PostgreSQL from the verifier only');
    lambdaSg.addEgressRule(dbSg, ec2.Port.tcp(5432), 'PostgreSQL to source and restored databases');

    const subnetGroup = new rds.SubnetGroup(this, 'DbSubnets', {
      vpc,
      description: 'Shared by the source and the restored database',
      vpcSubnets: { subnetType: ec2.SubnetType.PRIVATE_ISOLATED },
      removalPolicy: RemovalPolicy.DESTROY,
    });

    // RDS recovery points are encrypted with the SOURCE key, not the vault key.
    // With no kmsKey set, RDS uses the AWS managed key aws/rds, which nobody in
    // the account can schedule for deletion. A customer managed key would hand
    // an attacker a way to make every backup unreadable.
    const db = new rds.DatabaseInstance(this, 'Db', {
      engine: rds.DatabaseInstanceEngine.postgres({ version: rds.PostgresEngineVersion.VER_17 }),
      instanceType: ec2.InstanceType.of(ec2.InstanceClass.T4G, ec2.InstanceSize.MICRO),
      vpc,
      subnetGroup,
      securityGroups: [dbSg],
      databaseName: DB_NAME,
      credentials: rds.Credentials.fromGeneratedSecret('proof_admin'),
      iamAuthentication: true,
      storageEncrypted: true,
      storageType: rds.StorageType.GP3,
      allocatedStorage: 20,
      multiAz: false,
      publiclyAccessible: false,
      deletionProtection: true,
      backupRetention: Duration.days(1),
      removalPolicy: RemovalPolicy.DESTROY, // the teardown script lifts deletion protection first
    });

    // GOVERNANCE lock: no changeableFor. Setting it would switch the vault to
    // COMPLIANCE, which becomes irreversible after the grace time.
    const vault = new backup.BackupVault(this, 'Vault', {
      lockConfiguration: { minRetention: Duration.days(1), maxRetention: Duration.days(30) },
      removalPolicy: RemovalPolicy.DESTROY,
    });

    const backupRole = new iam.Role(this, 'BackupRole', {
      assumedBy: new iam.ServicePrincipal('backup.amazonaws.com'),
      managedPolicies: [
        iam.ManagedPolicy.fromAwsManagedPolicyName('service-role/AWSBackupServiceRolePolicyForBackup'),
      ],
    });
    const restoreRole = new iam.Role(this, 'RestoreRole', {
      assumedBy: new iam.ServicePrincipal('backup.amazonaws.com'),
      managedPolicies: [
        iam.ManagedPolicy.fromAwsManagedPolicyName('service-role/AWSBackupServiceRolePolicyForRestores'),
      ],
    });

    const plan = new backup.BackupPlan(this, 'Plan', { backupVault: vault });
    plan.addRule(new backup.BackupPlanRule({
      ruleName: 'daily',
      scheduleExpression: events.Schedule.cron({ hour: '5', minute: '0' }),
      deleteAfter: Duration.days(7),
    }));
    plan.addSelection('Db', {
      role: backupRole,
      resources: [backup.BackupResource.fromRdsDatabaseInstance(db)],
    });

    const dbFn = new NodejsFunction(this, 'DbFn', {
      entry: path.join(__dirname, '../lambda/db.ts'),
      runtime: lambda.Runtime.NODEJS_22_X,
      architecture: lambda.Architecture.ARM_64,
      timeout: Duration.minutes(2),
      memorySize: 512,
      vpc,
      vpcSubnets: { subnetType: ec2.SubnetType.PRIVATE_ISOLATED },
      securityGroups: [lambdaSg],
      logGroup: new logs.LogGroup(this, 'DbFnLogs', {
        retention: logs.RetentionDays.ONE_WEEK,
        removalPolicy: RemovalPolicy.DESTROY,
      }),
      bundling: { externalModules: [], minify: false },
    });
    // The restored instance gets a new resource id, unknown at deploy time, so
    // the id is a wildcard and the database user is what narrows this.
    dbFn.addToRolePolicy(new iam.PolicyStatement({
      actions: ['rds-db:connect'],
      resources: [`arn:${this.partition}:rds-db:${this.region}:${this.account}:dbuser:*/${VERIFIER_USER}`],
    }));

    new AgentGuardrails(this, 'Agent', {
      agentPrincipalArn: props.agentPrincipalArn,
      vaultArn: vault.backupVaultArn,
      dbArn: db.instanceArn,
    });

    const out = (name: string, value: string) => new CfnOutput(this, name, { value });
    out('DbInstanceId', db.instanceIdentifier);
    out('DbArn', db.instanceArn);
    out('DbSecretArn', db.secret!.secretArn);
    out('DbSubnetGroup', subnetGroup.subnetGroupName);
    out('DbSecurityGroup', dbSg.securityGroupId);
    out('VaultName', vault.backupVaultName);
    out('BackupRoleArn', backupRole.roleArn);
    out('RestoreRoleArn', restoreRole.roleArn);
    out('DbFunctionName', dbFn.functionName);
  }
}
