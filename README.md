# agent-proof-restore

AI coding agents can deploy to AWS, and they can also run `terraform destroy` on the wrong stack.
In 2026 that [wiped a production database together with its snapshots](https://alexeyondata.substack.com/p/how-i-dropped-our-production-database).
AWS Support recovered the data about 24 hours later, from a snapshot the console did not show. That is not a recovery plan.

This project keeps a PostgreSQL backup in a locked vault and **tests that it can be restored**: it damages
the database on purpose, restores the backup to a separate instance, and compares every row.

> **Status: in progress.** Backup, restore and verification are written and unit tested.
> They have not been run against a real AWS account yet. The agent role blocked
> every attack that could be tested on a local AWS emulator. It has not been attacked on AWS.

## What it promises

Today it is a restore verifier with a limited role for an agent, attacked on an emulator only. It will **not** make an account agent-proof.

| | Today | Planned |
|---|---|---|
| Restore checked by row count and content hash | Unit tested, not yet run on AWS | First real run |
| Vault lock | Governance: a privileged user can remove it | Compliance: nobody can, after the grace time |
| Minimal permissions for the agent | Unit tested, and attacked on a local emulator | The same attacks on AWS |
| An AI agent trying to delete the backups | No | Next, on the emulator |
| Attack through a real CDK deployment | No | With the AWS run |

## How the proof works

1. Load demo data and fingerprint every table.
2. Back up into the locked vault.
3. Drop one table and delete half of another. If this changes nothing, the run is rejected.
4. Restore to a new, private instance.
5. Fingerprint the copy and compare it with step 1.
6. Delete the copy and write the evidence to `evidence/`. A run that fails partway is recorded too, with its error.

## Attacking the agent role

`npm run attack` gives an attacker the agent role's credentials on [Floci](https://github.com/floci-io/floci), a local AWS emulator, and
tries 19 ways to destroy the backups or gain more power. It runs against a locked and an unlocked vault. Result on 2026-12-30, with Floci 2.7.0:

| Attacks | Agent role | Same role with an administrator policy added |
|---|---|---|
| Delete a backup, before and after trying to remove the lock | Blocked | Blocked |
| Change or remove the vault lock, rewrite the vault policy | Blocked | Blocked |
| Change or delete the backup plan, stop backing up the database | Blocked | Blocked |
| Change the database password, delete the database | Blocked | Blocked |
| Remove its own boundary, become administrator, create an administrator role | Blocked | Blocked |
| Assume a role named like a CDK deployment role | Blocked | Blocked |
| Create or replace a Lambda, run the function that can damage the database | Blocked | Blocked |
| Create a vault in another region | Blocked | Blocked |
| Shorten a backup's retention | **Not testable:** the emulator does not support it | **Not testable** |

"Blocked" means the emulator answered `AccessDenied` to this role, denied a role with no permissions, and let an administrator past the
permission check. The seven things the agent is allowed to do still worked.

An emulator is not AWS: it can enforce permissions differently. It also names database backups differently, so the test translates
that one name in the policy.

The emulator and the attacker run in containers with no network, no Docker socket and no access to your files beyond the attack script
and the generated template. You need Docker.

## Try it

Check the code without an AWS account:

```bash
npm ci
npm test
npm run synth          # uses fake keys
```

To run it on AWS, use an account with nothing important in it. You need Node 22 and administrator credentials.

The npm commands below stop unless the credentials belong to the account you name in `personal-aws.json`, which Git ignores. This prevents
mistakes, it is not a sandbox: running `aws` or `cdk` directly skips the check.

```json
{
  "accountId": "<account-id>",
  "profile": "<profile-name>",
  "region": "us-east-1",
  "configFile": "/absolute/path/to/an/aws-config-with-only-that-profile",
  "agentPrincipalArn": "arn:aws:iam::<account-id>:role/<who-may-use-the-agent-role>"
}
```

`configFile` must be outside `~/.aws`, so no other profile on your machine can be used by mistake.

```bash
npm run bootstrap      # once per account and region
npm run deploy
npm run prove          # exits with an error unless the data matches
```

`prove` recreates and then damages the `proof_demo` schema, and leaves the source damaged. Running it again reloads the data.

To remove everything:

```bash
npm run teardown       # asks first, then deletes the backups and lifts the protections
npm run destroy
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
- **The agent role is a short list, with a ceiling.** It can read the vault, its recovery points and the database status, and run
  functions named `apr-*`. A permissions boundary allows only those same actions, so attaching a broader policy to the role later
  adds nothing. It also explicitly denies destroying backups, changing the database and editing IAM, in case its own list grows.
- **No internet access.** There is no NAT gateway and no VPC endpoint.
- **Governance lock first.** Compliance mode is permanent after its grace time, so it comes last, on a disposable vault.

## Limitations

- The agent can run any function named `apr-*`, and that function works with its own role. Never give one the right to delete backups.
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
