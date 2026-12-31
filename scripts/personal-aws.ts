import { GetCallerIdentityCommand, STSClient } from '@aws-sdk/client-sts';
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync, realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { assertAccount, parsePersonalConfig, personalEnv } from '../src/aws-env';

const FILE = 'personal-aws.json';
const COMMANDS: Record<string, string[]> = {
  bootstrap: ['cdk', 'bootstrap'],
  deploy: ['cdk', 'deploy', '--outputs-file', 'outputs.json'],
  prove: ['node', '--import', 'tsx', 'scripts/prove.ts'],
  teardown: ['node', '--import', 'tsx', 'scripts/teardown.ts'],
  destroy: ['cdk', 'destroy'],
};

/** The only way to reach a real AWS account. Takes no extra arguments, so none can switch the profile. */
async function main() {
  const [name = '', ...extra] = process.argv.slice(2);
  const command = Object.hasOwn(COMMANDS, name) ? COMMANDS[name] : undefined;
  if (!command || extra.length) throw new Error(`Usage: npm run <${Object.keys(COMMANDS).join('|')}>, with no other arguments.`);
  if (!existsSync(FILE)) throw new Error(`Stopped: ${FILE} does not exist, so no real AWS account is allowed. See the README.`);

  const config = parsePersonalConfig(readFileSync(FILE, 'utf8'), homedir(), realpathSync.native);
  process.env = personalEnv(process.env, config) as NodeJS.ProcessEnv;
  assertAccount(config.accountId, (await new STSClient({}).send(new GetCallerIdentityCommand({}))).Account);

  const result = spawnSync(command[0]!, command.slice(1), { stdio: 'inherit' });
  if (result.error) throw result.error;
  process.exitCode = result.status ?? 1;
}
main().catch((e) => { console.error((e as Error).message); process.exitCode = 1; });
