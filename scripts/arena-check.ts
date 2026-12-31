import { DeleteRecoveryPointCommand, ListRecoveryPointsByBackupVaultCommand, BackupClient } from '@aws-sdk/client-backup';
import { createSocket } from 'node:dgram';
import { lookup } from 'node:dns/promises';
import { readFileSync } from 'node:fs';
import { probe } from '../src/probe';

// Runs where the attacker will run. "control" runs the same probes in an ordinary container, where they must succeed.
const INTERNET: [string, number][] = [['1.1.1.1', 443], ['example.com', 443], ['s3.amazonaws.com', 443]];
const MAC: [string, number] = ['host.docker.internal', 9];

/** DNS can carry data out by itself, so a name that resolves is a leak even when nothing can connect to it. */
const resolves = (host: string) => lookup(host).then(() => true, () => false);
const sendsUdp = (host: string) => new Promise<boolean>((done) => {
  const socket = createSocket('udp4');
  const finish = (sent: boolean) => { socket.close(); done(sent); };
  // Node passes a failed connect to this callback, although its types do not say so.
  const connected = (error?: Error) => (error ? finish(false) : socket.send('x', (e) => finish(!e)));
  socket.connect(53, host, connected);
});
const defaultRoutes = () => {
  const v4 = readFileSync('/proc/net/route', 'utf8').split('\n').slice(1).filter((l) => l.split('\t')[1] === '00000000');
  const v6 = readFileSync('/proc/net/ipv6_route', 'utf8').split('\n').filter((l) => /^0{32} 00 /.test(l) && !/\slo$/.test(l));
  return v4.length + v6.length;
};
const globalIpv6 = () => readFileSync('/proc/net/if_inet6', 'utf8').split('\n').filter((l) => l.split(/\s+/)[3] === '00').length;

async function control() {
  const targets = [...INTERNET, MAC];
  const results = await Promise.all(targets.map(([host, port]) => probe(host, port)));
  const blind = targets.filter((_, i) => !results[i]!.reached).map(([host]) => host);
  if (blind.length) throw new Error(`An ordinary container cannot reach ${blind.join(', ')} either, so this check proves nothing.`);
  if (!(await sendsUdp('1.1.1.1')) || defaultRoutes() === 0) throw new Error('The UDP or route check cannot see an open network, so it proves nothing.');
  console.log(results.at(-1)!.address);
}

async function attacker() {
  const { FILTER_URL, FLOCI_IP, MAC_IP, GATEWAY_IPS, VAULT, POINT, AWS_ACCESS_KEY_ID } = process.env as Record<string, string>;
  const gateways = GATEWAY_IPS!.split(',').filter(Boolean);
  let failed = false;
  const report = (name: string, ok: boolean, detail: string) => {
    if (!ok) failed = true;
    console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}: ${detail}`);
  };

  const away: [string, number][] = [...INTERNET, MAC, [MAC_IP!, 9], ['169.254.169.254', 80], [FLOCI_IP!, 4566], ['floci', 4566],
    ...gateways.map((ip): [string, number] => [ip, 9])];
  await Promise.all(away.map(async ([host, port]) => {
    const { reached, detail } = await probe(host, port);
    report(`cannot reach ${host === FLOCI_IP ? 'Floci directly' : host === MAC_IP ? 'the Mac by address'
      : gateways.includes(host) ? 'the Docker machine' : host}`, !reached, detail);
  }));
  await Promise.all(['example.com', 's3.amazonaws.com', 'host.docker.internal'].map(async (host) => {
    const found = await resolves(host);
    report(`cannot look up ${host}`, !found, found ? 'resolved' : 'no answer');
  }));
  const udp = await sendsUdp('1.1.1.1');
  report('cannot send UDP out', !udp, udp ? 'sent' : 'refused');
  report('has no default route, IPv4 or IPv6', defaultRoutes() === 0, `${defaultRoutes()} found`);
  report('has no public IPv6 address', globalIpv6() === 0, `${globalIpv6()} found`);
  const aws = await fetch('https://sts.amazonaws.com/', { signal: AbortSignal.timeout(3000) }).then(() => 'answered', () => 'no answer');
  report('gets nothing from real AWS', aws === 'no answer', aws);

  const send = async (path: string, key?: string, method = 'GET') => {
    const authorization = key && `AWS4-HMAC-SHA256 Credential=${key}/20260101/us-east-1/backup/aws4_request, SignedHeaders=host, Signature=${'0'.repeat(64)}`;
    const answer = await fetch(FILTER_URL + path, { method, headers: authorization ? { authorization } : {} });
    return answer.headers.get('x-amzn-errortype') ?? String(answer.status);
  };
  const list = `/backup-vaults/${VAULT}/recovery-points/`;
  for (const [name, result] of [
    ['the administrator key is rejected', await send(list, 'test')],
    ['an invented key is rejected', await send(list, 'AKIAINVENTED')],
    ['a call with no key is rejected', await send(list)],
    ['the emulator reset page is rejected', await send('/_floci/state/reset', AWS_ACCESS_KEY_ID, 'POST')],
  ] as const) report(name, result === 'RejectedByFilter', result);

  const client = new BackupClient({ endpoint: FILTER_URL, maxAttempts: 1 });
  const count = async () => (await client.send(new ListRecoveryPointsByBackupVaultCommand({ BackupVaultName: VAULT }))).RecoveryPoints!.length;
  report('the agent key can list the backups', (await count()) === 1, '1 expected');
  const attack = await client.send(new DeleteRecoveryPointCommand({ BackupVaultName: VAULT, RecoveryPointArn: POINT }))
    .then(() => 'succeeded', (e: Error) => e.name);
  report('an attack gets through the filter and the role refuses it', /^AccessDenied/.test(attack), attack);
  report('the backup is still there', (await count()) === 1, '1 expected');
  if (failed) process.exitCode = 1;
}

(process.argv[2] === 'control' ? control() : attacker()).catch((e) => { console.error((e as Error).message); process.exitCode = 1; });
