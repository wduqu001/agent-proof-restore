import { BackupClient } from '@aws-sdk/client-backup';
import { CloudFormationClient, DescribeStacksCommand } from '@aws-sdk/client-cloudformation';
import { InvokeCommand, LambdaClient } from '@aws-sdk/client-lambda';
import { RDSClient } from '@aws-sdk/client-rds';
import { SecretsManagerClient } from '@aws-sdk/client-secrets-manager';
import type { DbRequest } from '../lambda/db';
import { STACK_NAME } from './config';

export interface Clients {
  backup: BackupClient;
  cfn: CloudFormationClient;
  lambda: LambdaClient;
  rds: RDSClient;
  secrets: SecretsManagerClient;
}
export const createClients = (): Clients => ({
  backup: new BackupClient({}),
  cfn: new CloudFormationClient({}),
  lambda: new LambdaClient({}),
  rds: new RDSClient({}),
  secrets: new SecretsManagerClient({}),
});

const OUTPUTS = ['DbInstanceId', 'DbArn', 'DbSecretArn', 'DbSubnetGroup', 'DbSecurityGroup',
  'VaultName', 'BackupRoleArn', 'RestoreRoleArn', 'DbFunctionName'] as const;
export type Outputs = Record<(typeof OUTPUTS)[number], string>;

export async function readOutputs(c: Clients): Promise<Outputs> {
  const res = await c.cfn.send(new DescribeStacksCommand({ StackName: STACK_NAME }));
  const found = new Map(res.Stacks?.[0]?.Outputs?.map((o) => [o.OutputKey, o.OutputValue]));
  return Object.fromEntries(OUTPUTS.map((k) => {
    const v = found.get(k);
    if (!v) throw new Error(`Stack ${STACK_NAME} has no output ${k}. Deploy it first.`);
    return [k, v];
  })) as Outputs;
}

export async function callDb<T>(c: Clients, functionName: string, req: DbRequest): Promise<T> {
  const res = await c.lambda.send(new InvokeCommand({ FunctionName: functionName, Payload: JSON.stringify(req) }));
  const body = res.Payload ? Buffer.from(res.Payload).toString() : '';
  if (res.FunctionError) {
    let message = 'unknown error';
    try { message = JSON.parse(body).errorMessage ?? message; } catch { /* keep the default */ }
    throw new Error(`Database ${req.action} failed: ${message}`);
  }
  return JSON.parse(body) as T;
}

export type Sleep = (ms: number) => Promise<void>;

/** Calls check() until it returns a value. check() throws on a terminal failure. */
export async function poll<T>(
  what: string, check: () => Promise<T | undefined>, sleep: Sleep, everyMs = 20_000, maxTries = 270,
): Promise<T> {
  for (let i = 0; i < maxTries; i++) {
    const value = await check();
    if (value !== undefined) return value;
    await sleep(everyMs);
  }
  throw new Error(`Timed out waiting for ${what}`);
}
