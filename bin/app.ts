import { App } from 'aws-cdk-lib';
import { ProofStack } from '../lib/proof-stack';
import { requireMode } from '../src/aws-env';
import { STACK_NAME } from '../src/config';

requireMode(process.env, 'local', 'personal');
const app = new App();
new ProofStack(app, STACK_NAME, {
  env: { account: process.env.CDK_DEFAULT_ACCOUNT, region: process.env.CDK_DEFAULT_REGION },
  agentPrincipalArn: process.env.AGENT_PRINCIPAL_ARN!,
});
