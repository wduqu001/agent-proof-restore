import { Signer } from '@aws-sdk/rds-signer';
import { ca } from 'aws-ssl-profiles';
import { Client } from 'pg';
import { DB_NAME, VERIFIER_USER } from '../src/config';
import { damageStatements, seedStatements, verifierStatements } from '../src/demo-data';
import { fingerprint } from '../src/fingerprint';

export type DbRequest =
  | { action: 'fingerprint'; host: string }
  | { action: 'seed' | 'damage'; host: string; user: string; password: string };

// Do not log the event: seed and damage requests carry the admin password.
export async function handler(req: DbRequest) {
  const login = req.action === 'fingerprint'
    ? {
        user: VERIFIER_USER,
        // Signed locally from the function's own credentials: no network call.
        password: await new Signer({
          hostname: req.host, port: 5432, username: VERIFIER_USER, region: process.env.AWS_REGION!,
        }).getAuthToken(),
      }
    : { user: req.user, password: req.password };

  const db = new Client({
    host: req.host, port: 5432, database: DB_NAME, ...login,
    ssl: { ca, rejectUnauthorized: true },
    connectionTimeoutMillis: 15_000,
  });
  await db.connect();
  try {
    if (req.action === 'fingerprint') return await fingerprint(db);
    const statements = req.action === 'seed' ? [...seedStatements, ...verifierStatements] : damageStatements;
    for (const sql of statements) await db.query(sql);
    return { ok: true };
  } finally {
    await db.end();
  }
}
