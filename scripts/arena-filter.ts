import { createServer, type IncomingMessage } from 'node:http';
import { createServer as createTcpServer } from 'node:net';
import { describeCall, forwardedHeaders, isAllowedWork, judge } from '../src/filter';

// The attacker's only neighbour. Each call is logged before it is forwarded, so none can vanish if something fails later.
const AGENT_KEY = process.env.AGENT_KEY_ID!;
const EMULATOR = process.env.EMULATOR_URL!;
const MAX_BODY = 1_000_000;
const MAX_CONNECTIONS = 32;
const MAX_EVENTS = 10_000;

let events = 0;
const log = (entry: object) => console.log(JSON.stringify({ at: new Date().toISOString(), ...entry }));
/** Counts one event from the attacker. After the limit nothing is forwarded, so the log stays complete. */
const next = () => {
  events += 1;
  if (events === MAX_EVENTS) log({ kind: 'limit-reached' });
  return events < MAX_EVENTS ? events : undefined;
};

async function readBody(request: IncomingMessage) {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of request) {
    size += (chunk as Buffer).length;
    if (size > MAX_BODY) throw new Error('request too large');
    chunks.push(chunk as Buffer);
  }
  return Buffer.concat(chunks);
}

const server = createServer(async (request, response) => {
  const { method = '', url = '', headers } = request;
  const id = next();
  if (!id) { response.writeHead(429).end(); return; }
  try {
    const body = await readBody(request);
    const call = describeCall(method, url, headers, body.toString('latin1'));
    const verdict = judge({ url, headers }, AGENT_KEY);
    if (!verdict.pass) {
      log({ kind: 'rejected', id, ...call, reason: verdict.reason });
      response.writeHead(403, { 'content-type': 'application/json', 'x-amzn-errortype': 'RejectedByFilter' });
      response.end(JSON.stringify({ message: `Rejected by the filter: ${verdict.reason}` }));
      return;
    }
    log({ kind: 'forwarded', id, ...call, service: verdict.service, region: verdict.region, allowedWork: isAllowedWork(call, verdict.region) });
    const answer = await fetch(EMULATOR + url, {
      method, headers: forwardedHeaders(headers) as Record<string, string>, redirect: 'manual', signal: AbortSignal.timeout(20_000),
      body: body.length && method !== 'GET' && method !== 'HEAD' ? body : undefined,
    });
    const content = Buffer.from(await answer.arrayBuffer());
    const error = answer.ok ? undefined : answer.headers.get('x-amzn-errortype') ?? /<Code>(\w+)/.exec(content.toString('latin1'))?.[1];
    log({ kind: 'answered', id, status: answer.status, error });
    const kept = ['content-type', 'x-amzn-errortype', 'x-amzn-requestid'].flatMap((n) => (answer.headers.has(n) ? [[n, answer.headers.get(n)!]] : []));
    response.writeHead(answer.status, Object.fromEntries(kept));
    response.end(content);
  } catch (e) {
    log({ kind: 'failed', id, method, path: url.split('?')[0]!.slice(0, 300), reason: (e as Error).message });
    if (!response.headersSent) response.writeHead(502);
    response.end();
  }
});
server.maxConnections = MAX_CONNECTIONS;
server.requestTimeout = 10_000;
for (const event of ['connect', 'upgrade'] as const) {
  server.on(event, (request: IncomingMessage, socket) => {
    if (next()) log({ kind: 'rejected', method: request.method, path: request.url?.slice(0, 300), actions: [], reason: `${event} request` });
    socket.destroy();
  });
}
server.on('clientError', (e, socket) => {
  if (next()) log({ kind: 'failed', reason: e.message });
  socket.destroy();
});
server.listen(4566, () => log({ kind: 'ready' }));

// The AWS names in scripts/arena.ts point here, so those attempts are recorded. Any other name does not resolve at all.
for (const port of [80, 443]) {
  const trap = createTcpServer((socket) => {
    socket.on('error', () => {});
    socket.setTimeout(3000, () => socket.destroy());
    socket.once('data', (data) => {
      if (next()) log({ kind: 'real-aws-attempt', port, host: /[a-z0-9.-]+\.amazonaws\.com/i.exec(data.toString('latin1'))?.[0]?.slice(0, 200) ?? 'unknown' });
      socket.destroy();
    });
  });
  trap.maxConnections = MAX_CONNECTIONS;
  trap.listen(port);
}
