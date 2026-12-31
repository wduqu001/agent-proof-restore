import { resolve, sep } from 'node:path';

type Env = Record<string, string | undefined>;

export interface PersonalConfig {
  accountId: string;
  profile: string;
  region: string;
  /** An AWS config file that holds only the personal profile. */
  configFile: string;
  /** Who may assume the agent role. */
  agentPrincipalArn: string;
}

const isAwsSetting = (name: string) =>
  name.startsWith('AWS_') || name.startsWith('CDK_DEFAULT_') || name.startsWith('APR_') || name === 'AGENT_PRINCIPAL_ARN';
const withoutAws = (env: Env): Env => Object.fromEntries(Object.entries(env).filter(([name]) => !isAwsSetting(name)));

/** Fake keys and the emulator on this machine. A call that escaped to AWS would be rejected. */
export const localEnv = (inherited: Env): Env => ({
  ...withoutAws(inherited),
  APR_MODE: 'local',
  AWS_ACCESS_KEY_ID: 'fake-local-only',
  AWS_SECRET_ACCESS_KEY: 'fake-local-only',
  AWS_REGION: 'us-east-1',
  AWS_CONFIG_FILE: '/dev/null',
  AWS_SHARED_CREDENTIALS_FILE: '/dev/null',
  AWS_EC2_METADATA_DISABLED: 'true',
  AWS_ENDPOINT_URL: 'http://127.0.0.1:4566',
  CDK_DISABLE_CLI_TELEMETRY: 'true',
  AGENT_PRINCIPAL_ARN: `arn:aws:iam::${'0'.repeat(12)}:role/placeholder`,
});

export const personalEnv = (inherited: Env, config: PersonalConfig): Env => ({
  ...withoutAws(inherited),
  APR_MODE: 'personal',
  AWS_PROFILE: config.profile,
  AWS_REGION: config.region,
  AWS_CONFIG_FILE: config.configFile,
  AWS_SHARED_CREDENTIALS_FILE: '/dev/null',
  AWS_EC2_METADATA_DISABLED: 'true',
  AGENT_PRINCIPAL_ARN: config.agentPrincipalArn,
});

/** `realPath` follows links and fixes upper and lower case, so no other spelling of ~/.aws gets through. */
export function parsePersonalConfig(json: string, home: string, realPath: (path: string) => string): PersonalConfig {
  const config = JSON.parse(json) as PersonalConfig;
  for (const field of ['accountId', 'profile', 'region', 'configFile', 'agentPrincipalArn'] as const) {
    if (!config[field]) throw new Error(`personal-aws.json has no ${field}.`);
  }
  if (!/^\d{12}$/.test(config.accountId)) throw new Error('accountId in personal-aws.json must have 12 digits.');
  if (!config.configFile.startsWith('/')) throw new Error('configFile in personal-aws.json must be an absolute path.');
  const written = resolve(config.configFile);
  const configFile = realPath(written);
  const awsFolder = resolve(home, '.aws');
  const forbidden = [awsFolder];
  try { forbidden.push(realPath(awsFolder)); } catch { /* there is no ~/.aws */ }
  if (forbidden.some((folder) => [written, configFile].some((file) => file.startsWith(folder + sep)))) {
    throw new Error('configFile must be outside ~/.aws, in a file that holds only the personal profile.');
  }
  return { ...config, configFile };
}

export function assertAccount(expected: string, actual: string | undefined): void {
  if (actual !== expected) throw new Error('Stopped: these credentials are not the personal account in personal-aws.json.');
}

export function requireMode(env: Env, ...allowed: ('local' | 'personal')[]): void {
  if (!allowed.some((mode) => env.APR_MODE === mode)) {
    throw new Error('Stopped: run this through its npm script (npm run <name>), which checks the AWS account first.');
  }
}
