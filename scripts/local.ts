import { spawnSync } from 'node:child_process';
import { localEnv } from '../src/aws-env';

/** Runs any command with fake AWS keys, pointed at the emulator on this machine. */
const [command, ...args] = process.argv.slice(2);
if (!command) {
  console.error('Usage: npm run local -- <command> [arguments]');
  process.exit(2);
}
const result = spawnSync(command, args, { stdio: 'inherit', env: localEnv(process.env) as NodeJS.ProcessEnv });
if (result.error) console.error(result.error.message);
process.exitCode = result.status ?? 1;
