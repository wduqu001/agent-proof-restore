import { boundary, createWorld, identity, openSession, waitForEmulator } from './emulator-world';

/** Creates one locked vault, database and agent role, then prints the agent's keys. They work only on the emulator. */
async function main() {
  await waitForEmulator();
  const world = await createWorld('arena', true);
  console.log(JSON.stringify({ vault: world.vault, point: world.point, ...(await openSession(world, { identity, boundary })) }));
}
main().catch((e) => { console.error(e); process.exitCode = 1; });
