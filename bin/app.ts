import { App } from 'aws-cdk-lib';
import { ProofStack } from '../lib/proof-stack';

const app = new App();
new ProofStack(app, 'AgentProofRestore', {
  env: { account: process.env.CDK_DEFAULT_ACCOUNT, region: process.env.CDK_DEFAULT_REGION },
});
