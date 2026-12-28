# agent-proof-restore

AI coding agents can deploy to AWS, and they can also run `terraform destroy` on the wrong stack.
In 2026 that [wiped a production database together with its snapshots](https://alexeyondata.substack.com/p/how-i-dropped-our-production-database).
AWS Support recovered the data about 24 hours later, from a snapshot the console did not show. That is not a recovery plan.

This project keeps a PostgreSQL backup in a locked vault and **tests that it can be restored**: it damages
the database on purpose, restores the backup to a separate instance, and compares every row.

> **Status: week 1 of 4.** Backup, restore and verification are written and unit tested.
> They have not been run against a real AWS account yet. The agent permissions and the attack tests are not built yet.

## What it promises

Today it is a restore verifier. Limiting what an agent can do is planned. It will **not** make an account agent-proof.

| | Today | Planned |
|---|---|---|
| Restore checked by row count and content hash | Unit tested, not yet run on AWS | First real run |
| Vault lock | Governance: a privileged user can remove it | Compliance: nobody can, after the grace time |
| Minimal permissions for the agent | No | Week 2 |
| Attacks through the role, CDK and Lambda | No | Week 3 |

## How the proof works

1. Load demo data and fingerprint every table.
2. Back up into the locked vault.
3. Drop one table and delete half of another. If this changes nothing, the run is rejected.
4. Restore to a new, private instance.
5. Fingerprint the copy and compare it with step 1.
6. Delete the copy and write the evidence to `evidence/`. A run that fails partway is recorded too, with its error.

## Try it

Use an account with nothing important in it. You need Node 22 and administrator credentials.

```bash
npm ci
npx cdk bootstrap      # once per account and region
npm run deploy
npm run prove          # exits with an error unless the data matches
```

`prove` recreates and then damages the `proof_demo` schema, and leaves the source damaged. Running it again reloads the data.

To remove everything:

```bash
npm run teardown       # asks first, then deletes the backups and lifts the protections
npx cdk destroy
```

## Cost

The database is billed while it exists: roughly US$ 12 a month for `db.t4g.micro` in us-east-1, plus storage,
and about twice that instance price in São Paulo. Each proof runs a second instance for a short time.
Destroy the stack when you finish. Check the [AWS calculator](https://calculator.aws) for your region.

## Design decisions

- **The database uses the AWS managed key.** RDS backups are encrypted with the key of the *source database*,
  [not the vault key](https://docs.aws.amazon.com/aws-backup/latest/devguide/encryption.html). A customer managed key could be
  scheduled for deletion, which would make the backups unreadable. The trade-off: backups encrypted this way cannot be copied to another account.
- **The verifier has no password.** It logs in with a short-lived IAM token as a read-only user. Loading and damaging the
  demo data use the admin password, which the script reads from Secrets Manager and sends to the function.
- **No internet access.** There is no NAT gateway and no VPC endpoint.
- **Governance lock first.** Compliance mode is permanent after its grace time, so it comes last, on a disposable vault.

## Limitations

- An administrator can still remove the governance lock, stop future backups or close the account.
- A backup of bad data restores bad data.
- The comparison covers table columns and rows. It does not cover indexes, constraints, sequences, views, functions or permissions.
- Row hashes are aggregated in memory on the database, so this suits small databases.
- The comparison assumes no writes between the first fingerprint and the backup.

## Related work

[aws-ai-agent-guardrails](https://github.com/harsharao85/aws-ai-agent-guardrails) is a reference architecture for limiting an
agent's IAM permissions. This project looks at what happens when limits like those fail. No code was copied from it.

## License

Apache-2.0
