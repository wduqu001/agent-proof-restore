import { PGlite } from '@electric-sql/pglite';
import { beforeEach, describe, expect, it } from 'vitest';
import { damageStatements, seedStatements } from '../src/demo-data';
import { compare, fingerprint, Queryable } from '../src/fingerprint';

// PGlite is real PostgreSQL compiled to WebAssembly, so the SQL is really executed.
const open = async () => {
  const pg = new PGlite();
  for (const s of seedStatements) await pg.query(s);
  return pg as unknown as Queryable;
};
let a: Queryable;
let b: Queryable;
beforeEach(async () => { a = await open(); b = await open(); }, 60_000);
const diff = async () => compare(await fingerprint(a), await fingerprint(b));

describe('fingerprint', () => {
  it('matches two identical databases and counts every row', async () => {
    const f = await fingerprint(a);
    expect(f['proof_demo.customers']!.rows).toBe(1000);
    expect(f['proof_demo.orders']!.rows).toBe(5000);
    expect(await diff()).toEqual([]);
  });
  it('ignores physical row order and session settings', async () => {
    await b.query('CREATE TABLE tmp_copy AS SELECT * FROM proof_demo.orders ORDER BY id DESC');
    await b.query('TRUNCATE proof_demo.orders');
    await b.query('INSERT INTO proof_demo.orders SELECT * FROM tmp_copy');
    await b.query('DROP TABLE tmp_copy');
    await b.query(`SET TimeZone = 'America/Sao_Paulo'`);
    await b.query(`SET DateStyle = 'SQL, DMY'`);
    expect(await diff()).toEqual([]);
  });
  it('catches one changed value when the row count is the same', async () => {
    await b.query('UPDATE proof_demo.orders SET total = total + 0.01 WHERE id = 42');
    expect(await diff()).toEqual(['proof_demo.orders: same row count, different content']);
  });
  it('tells NULL from an empty string', async () => {
    await b.query(`UPDATE proof_demo.customers SET email = '' WHERE id = 7`);
    expect(await diff()).toHaveLength(1);
  });
  it('catches a changed column type', async () => {
    await b.query('ALTER TABLE proof_demo.customers ALTER COLUMN email TYPE varchar(200)');
    expect(await diff()).toEqual(['proof_demo.customers: columns differ']);
  });
  it('detects the demo damage', async () => {
    for (const s of damageStatements) await b.query(s);
    expect(await diff()).toEqual([
      'proof_demo.customers: 1000 rows in source, 500 restored',
      'proof_demo.orders: missing from the restored database',
    ]);
  });
  it('handles quoted identifiers', async () => {
    for (const d of [a, b]) await d.query('CREATE TABLE "We""ird T" ("a b" int)');
    expect(await diff()).toEqual([]);
  });
  it('refuses to pass on an empty source', () => {
    expect(compare({}, {})).toHaveLength(1);
  });
});
