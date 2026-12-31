import { connect } from 'node:net';

/** A refused connection still means the machine answered, so it counts as reached. */
export const probe = (host: string, port: number) => new Promise<{ reached: boolean; detail: string; address?: string }>((done) => {
  const socket = connect({ host, port });
  let address: string | undefined;
  const finish = (reached: boolean, detail: string) => { socket.destroy(); done({ reached, detail, address }); };
  socket.on('lookup', (_error, found) => { address = String(found); });
  socket.setTimeout(3000, () => finish(false, 'timeout'));
  socket.on('connect', () => finish(true, 'connected'));
  socket.on('error', (e: NodeJS.ErrnoException) => finish(e.code === 'ECONNREFUSED' || e.code === 'ECONNRESET', e.code ?? e.message));
});
