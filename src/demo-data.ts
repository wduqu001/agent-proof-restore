import { DEMO_SCHEMA as S, VERIFIER_USER as V } from './config';

/** Awkward types on purpose: timestamps, money-like numerics, JSON, bytes, NULLs, Unicode. */
export const seedStatements: string[] = [
  `DROP SCHEMA IF EXISTS ${S} CASCADE`,
  `CREATE SCHEMA ${S}`,
  `CREATE TABLE ${S}.customers (
     id int PRIMARY KEY, name text NOT NULL, email text, created_at timestamptz NOT NULL)`,
  `CREATE TABLE ${S}.orders (
     id int PRIMARY KEY, customer_id int NOT NULL REFERENCES ${S}.customers(id),
     total numeric(12,2) NOT NULL, detail jsonb NOT NULL, receipt bytea)`,
  `INSERT INTO ${S}.customers
     SELECT i, 'Cliente nº ' || i, CASE WHEN i % 7 = 0 THEN NULL ELSE 'c' || i || '@example.com' END,
            timestamptz '2026-01-01 00:00:00+00' + i * interval '37 minutes'
     FROM generate_series(1, 1000) i`,
  `INSERT INTO ${S}.orders
     SELECT i, 1 + i % 1000, (i * 1.37)::numeric(12,2), jsonb_build_object('items', i % 9, 'gift', i % 2 = 0),
            decode(md5(i::text), 'hex')
     FROM generate_series(1, 5000) i`,
];

/** Needs the rds_iam role, which exists only on RDS. */
export const verifierStatements: string[] = [
  `DO $$ BEGIN CREATE ROLE ${V} LOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END $$`,
  `GRANT rds_iam TO ${V}`,
  `GRANT USAGE ON SCHEMA ${S} TO ${V}`,
  `GRANT SELECT ON ALL TABLES IN SCHEMA ${S} TO ${V}`,
];

/** What a runaway agent might do. Only ever touches the demo schema. */
export const damageStatements: string[] = [
  `DROP TABLE ${S}.orders`,
  `DELETE FROM ${S}.customers WHERE id % 2 = 0`,
];
