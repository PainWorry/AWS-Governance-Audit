# Sample output

`findings.json` and `REPORT.md` come from a run against a **mocked AWS account** ([moto](https://github.com/getmoto/moto)).
Every resource, ID and the account number `123456789012` are fake. No real account was scanned.

The mock had: two unattached volumes, an idle Elastic IP, a security group open on SSH and PostgreSQL,
a console user without MFA and with AdministratorAccess attached directly, a `*:*` customer policy,
two buckets without lifecycle rules, and no CloudTrail trail.

moto does not implement IAM Access Analyzer, so that check appears under "Checks that could not run".
That section is how the report shows any check that fails in a real account too.
