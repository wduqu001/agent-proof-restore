# agent-proof-restore

A public portfolio project: it backs up PostgreSQL on AWS into a locked vault, damages the source, restores to a
separate instance and compares every row. `README.md` holds the status, design decisions and limitations.

If a local `TODO.md` exists, read it before choosing or finishing work, and tick an item once its check passes. It is
git-ignored; keep it that way.

## Public by default

Treat every tracked file, commit message, PR, issue, CI log and screenshot as public.

- Use placeholders for anything that identifies a real account: `arn:aws:rds:us-east-1:<account-id>:db:<name>`.
  This covers ARNs, account IDs, resource IDs, endpoints, and the name, email or employer of anyone involved.
- Keep credentials in the AWS credential chain or Secrets Manager. Never write keys, passwords, tokens or `.env`
  values to a file, a log, a test fixture or the chat.
- `evidence/`, `outputs.json` and `cdk.out/` contain real identifiers and stay git-ignored. To share a proof run, copy
  only the result, row counts, hashes and durations.
- The `seed` and `damage` Lambda requests carry the admin password: log the action name, not the event.
- `.githooks/pre-commit` blocks commits containing AWS keys, private keys or account IDs. Turn it on once per clone with
  `git config core.hooksPath .githooks`. When it blocks, replace the value with a placeholder; never use `--no-verify`.
- The hook misses passwords, endpoints, names, commit messages and PR text, so read those yourself before publishing.
- Commit with the owner's personal Git identity, set in this repository. The global one is a work address.
- If a secret was exposed, tell the owner to rotate it first. Removing it from Git does not revoke it.

## AWS changes

Ask the owner before each `deploy`, `prove`, `teardown`, `cdk bootstrap` or `cdk destroy`, naming the account and region.
They cost money or change real resources, and belong only in a disposable account.

Follow the [AWS Well-Architected Framework](https://docs.aws.amazon.com/wellarchitected/latest/framework/welcome.html).
For each infrastructure change, state which pillars it affects and any trade-off. Here the pillars mean:

| Pillar | In this project |
|---|---|
| Security | Least privilege per role, IAM database login for the verifier, isolated subnets, access by security group, encryption at rest and verified TLS |
| Reliability | A backup counts only after a restore matches. Every failure leaves a record and attempts cleanup |
| Operational excellence | All infrastructure in CDK, each guarantee asserted in `test/stack.test.ts` |
| Cost optimization | No NAT gateway or paid endpoints, small instances, restored copies deleted after each run |
| Performance efficiency | Size from measurements. Row hashing runs in database memory, so it suits small databases |
| Sustainability | Graviton (ARM64), short log retention, nothing left running |

Deliberate exceptions, because this is a short-lived demo: single-AZ, one-day RDS retention, `RemovalPolicy.DESTROY`.

Two choices look like mistakes and are intentional:

- **Governance vault lock:** adding `changeableFor` switches it to compliance mode, which nobody can undo after the grace
  time. Get the owner's explicit approval first.
- **AWS managed key for RDS:** RDS backups use the source database's key, and a customer managed key could be scheduled
  for deletion, making every backup unreadable.

## Changing code

- Run `npm run typecheck`, `npm test` and `npm run synth` before calling a change done. If a sandbox blocks the `tsx`
  pipe (`listen EPERM`), use `npx cdk synth --quiet --app "node --import tsx bin/app.ts"`.
- For a fix, watch the new test fail first.
- Unit tests mock AWS. Claim that something works on AWS only after a real run, and update the README status with it.
- Restored instances start with `RESTORED_PREFIX`, and cleanup deletes nothing else. Keep that check.
