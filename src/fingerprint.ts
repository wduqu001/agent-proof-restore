/** The slice of a PostgreSQL client this module needs. */
export interface Queryable {
  query(sql: string, params?: unknown[]): Promise<{ rows: Record<string, unknown>[] }>;
}

export interface TableFingerprint {
  rows: number;
  /** Hash of column names, types and nullability, in order. */
  columns: string;
  /** Hash of every row, independent of physical row order. */
  content: string;
}
export type Fingerprint = Record<string, TableFingerprint>;

const ident = (s: string) => `"${s.replace(/"/g, '""')}"`;

/** Fingerprints every ordinary and partitioned table outside the system schemas. */
export async function fingerprint(db: Queryable): Promise<Fingerprint> {
  // One snapshot for all tables, and fixed output settings so that the same
  // value always renders as the same text on both databases.
  await db.query('BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY');
  try {
    await db.query(`SET LOCAL TimeZone = 'UTC'`);
    await db.query(`SET LOCAL DateStyle = 'ISO, YMD'`);
    await db.query(`SET LOCAL IntervalStyle = 'iso_8601'`);
    await db.query(`SET LOCAL extra_float_digits = 1`);
    await db.query(`SET LOCAL bytea_output = 'hex'`);

    const tables = await db.query(`
      SELECT n.nspname AS schema, c.relname AS name,
             md5(coalesce(string_agg(
               format('%s|%s|%s', a.attname, format_type(a.atttypid, a.atttypmod), a.attnotnull),
               E'\\n' ORDER BY a.attnum), '')) AS columns
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
      LEFT JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
      WHERE c.relkind IN ('r', 'p') AND NOT c.relispartition
        AND n.nspname <> 'information_schema' AND n.nspname NOT LIKE 'pg\\_%'
      GROUP BY 1, 2 ORDER BY 1, 2`);

    const result: Fingerprint = {};
    for (const t of tables.rows) {
      const schema = String(t.schema);
      const name = String(t.name);
      const r = await db.query(`
        SELECT count(*)::text AS rows,
               md5(coalesce(string_agg(h, '' ORDER BY h COLLATE "C"), '')) AS content
        FROM (SELECT md5(t::text) AS h FROM ${ident(schema)}.${ident(name)} t) s`);
      result[`${schema}.${name}`] = {
        rows: Number(r.rows[0]!.rows),
        columns: String(t.columns),
        content: String(r.rows[0]!.content),
      };
    }
    return result;
  } finally {
    await db.query('ROLLBACK');
  }
}

/** Returns one message per difference. An empty array means a match. */
export function compare(source: Fingerprint, restored: Fingerprint): string[] {
  const totalRows = Object.values(source).reduce((n, t) => n + t.rows, 0);
  if (totalRows === 0) return ['source has no rows, so a match would prove nothing'];

  const diffs: string[] = [];
  for (const name of [...new Set([...Object.keys(source), ...Object.keys(restored)])].sort()) {
    const a = source[name];
    const b = restored[name];
    if (!a) diffs.push(`${name}: only in the restored database`);
    else if (!b) diffs.push(`${name}: missing from the restored database`);
    else if (a.columns !== b.columns) diffs.push(`${name}: columns differ`);
    else if (a.rows !== b.rows) diffs.push(`${name}: ${a.rows} rows in source, ${b.rows} restored`);
    else if (a.content !== b.content) diffs.push(`${name}: same row count, different content`);
  }
  return diffs;
}
