import { ArnFormat, Stack } from 'aws-cdk-lib';
import * as iam from 'aws-cdk-lib/aws-iam';
import { Construct } from 'constructs';

export interface AgentGuardrailsProps {
  /** Who may assume the agent role. */
  agentPrincipalArn: string;
  vaultArn: string;
  dbArn: string;
}

/** The role an AI agent works with: it can look at the backups and run `apr-*` functions, and nothing else. */
export class AgentGuardrails extends Construct {
  constructor(scope: Construct, id: string, props: AgentGuardrailsProps) {
    super(scope, id);
    const stack = Stack.of(this);
    const arn = (service: string, resource: string, resourceName: string) =>
      stack.formatArn({ service, resource, resourceName, arnFormat: ArnFormat.COLON_RESOURCE_NAME });

    const allows = () => [
      new iam.PolicyStatement({
        actions: ['lambda:InvokeFunction', 'lambda:GetFunction'],
        resources: [arn('lambda', 'function', 'apr-*')],
      }),
      new iam.PolicyStatement({
        actions: ['backup:DescribeBackupVault', 'backup:ListRecoveryPointsByBackupVault'],
        resources: [props.vaultArn],
      }),
      new iam.PolicyStatement({
        actions: ['backup:DescribeRecoveryPoint'],
        resources: [arn('rds', 'snapshot', 'awsbackup:*')],
      }),
      new iam.PolicyStatement({ actions: ['rds:DescribeDBInstances'], resources: [props.dbArn] }),
      new iam.PolicyStatement({ actions: ['sts:GetCallerIdentity'], resources: ['*'] }),
    ];

    // The boundary is a ceiling, not a grant, so it needs the same allows as the role.
    // Its denies hold even if someone attaches a broader policy to the role later.
    const boundary = new iam.ManagedPolicy(this, 'Boundary', {
      description: 'Ceiling for the AI agent role',
      statements: [
        ...allows(),
        new iam.PolicyStatement({
          effect: iam.Effect.DENY,
          actions: [
            ...['Associate', 'Cancel', 'Copy', 'Create', 'Delete', 'Disassociate', 'Put', 'Revoke', 'Start', 'Stop', 'Tag', 'Untag', 'Update']
              .map((v) => `backup:${v}*`),
            ...['Add', 'Copy', 'Create', 'Delete', 'Modify', 'Promote', 'Reboot', 'Remove', 'Reset', 'Restore', 'Start', 'Stop'].map((v) => `rds:${v}*`),
            'iam:PassRole',
            ...['Add', 'Attach', 'Create', 'Delete', 'Detach', 'Put', 'Remove', 'Set', 'Tag', 'Untag', 'Update'].map((v) => `iam:${v}*`),
            ...['Add', 'Create', 'Delete', 'Publish', 'Put', 'Remove', 'Tag', 'Untag', 'Update'].map((v) => `lambda:${v}*`),
            'sts:AssumeRole*',
          ],
          resources: ['*'],
        }),
        new iam.PolicyStatement({
          effect: iam.Effect.DENY,
          actions: ['backup:*', 'lambda:*', 'rds:*'],
          resources: ['*'],
          conditions: { StringNotEquals: { 'aws:RequestedRegion': stack.region } },
        }),
      ],
    });

    const role = new iam.Role(this, 'Role', {
      roleName: 'apr-agent',
      assumedBy: new iam.ArnPrincipal(props.agentPrincipalArn),
      permissionsBoundary: boundary,
    });
    allows().forEach((statement) => role.addToPolicy(statement));
  }
}
