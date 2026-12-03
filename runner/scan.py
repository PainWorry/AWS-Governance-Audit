"""Run the audit: assume the read-only role per account, loop regions, write findings.json.

Examples (from the repository root):
    python -m runner.scan --regions ap-southeast-1
    python -m runner.scan --profile personal --regions ap-southeast-1 us-east-1 --cost-explorer
    python -m runner.scan --role-arn arn:aws:iam::<ACCOUNT_ID>:role/governance-audit-readonly --all-regions
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Iterator

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from checks import security
from checks.common import Check, Ctx, Finding, error_code, read_only_session
from checks.cost import checks as cost

SESSION_NAME = "governance-audit"


def account_sessions(args: argparse.Namespace, errors: list[dict]) -> Iterator[tuple[str, boto3.Session]]:
    """Yield one read-only session per target account, created just before that account is scanned.

    No role ARN: the profile's own credentials, kept refreshable (SSO and assume-role profiles renew).
    Role ARNs: each role is assumed lazily, so a long scan of account 1 cannot expire account 2's credentials.
    """
    if not args.role_arn:
        session = read_only_session(profile_name=args.profile)
        if session.get_credentials() is None:
            sys.exit("No AWS credentials found. Set a profile (--profile) or run 'aws configure'.")
        yield session.client("sts", region_name=args.home_region).get_caller_identity()["Account"], session
        return
    # The base session is not guarded: it only calls sts:AssumeRole and never touches account resources.
    sts = boto3.Session(profile_name=args.profile).client("sts", region_name=args.home_region)
    for arn in args.role_arn:
        account = arn.split(":")[4]
        params = {"RoleArn": arn, "RoleSessionName": SESSION_NAME, "DurationSeconds": 3600}
        if args.external_id:
            params["ExternalId"] = args.external_id
        try:
            creds = sts.assume_role(**params)["Credentials"]
        except (ClientError, BotoCoreError) as exc:
            errors.append({"account": account, "region": "global", "check": "assume_role",
                           "resource": arn, "error": error_code(exc)})
            continue
        yield account, read_only_session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
        )


def run_checks(ctx: Ctx, checks: list[Check]) -> list[Finding]:
    findings: list[Finding] = []
    for check in checks:
        try:
            findings.extend(check(ctx))
        except Exception as exc:  # one failed check must not stop the scan
            ctx.errors.append({"account": ctx.account, "region": ctx.region, "check": check.__name__,
                               "resource": "", "error": error_code(exc)})
    return findings


def dedupe(findings: list[Finding]) -> list[Finding]:
    """Global resources (IAM roles, S3 buckets) can be reported by every region; keep one copy."""
    seen, out = set(), []
    for f in findings:
        key = (f.pillar, f.check, f.account, f.region, f.resource, f.detail)
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


def scan(args: argparse.Namespace) -> dict:
    started = dt.datetime.now(dt.timezone.utc)
    global_checks: list[Check] = []
    regional_checks: list[Check] = []
    if "cost" in args.lanes:
        global_checks += cost.GLOBAL + (cost.OPTIONAL_GLOBAL if args.cost_explorer else [])
        regional_checks += cost.REGIONAL
    if "security" in args.lanes:
        global_checks += security.GLOBAL
        regional_checks += security.REGIONAL

    findings: list[Finding] = []
    errors: list[dict] = []
    accounts = []
    regions: list[str] = []
    for account, session in account_sessions(args, errors):
        accounts.append(account)
        regions = args.regions
        if args.all_regions:
            ec2 = session.client("ec2", region_name=args.home_region)
            regions = sorted(r["RegionName"] for r in ec2.describe_regions()["Regions"])
        print(f"account {account}: {len(regions)} region(s)", file=sys.stderr)
        findings += run_checks(Ctx(session, account, args.home_region, started, errors), global_checks)
        for region in regions:
            findings += run_checks(Ctx(session, account, region, started, errors), regional_checks)

    return {
        "meta": {
            "run_id": started.strftime("%Y%m%dT%H%M%SZ"),
            "started": started.isoformat(timespec="seconds"),
            "finished": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "accounts": accounts,
            "regions": regions,
            "lanes": args.lanes,
            "cost_explorer": args.cost_explorer,
            "errors": errors,
        },
        "findings": [asdict(f) for f in dedupe(findings)],
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Read-only AWS governance audit (cost + security).")
    p.add_argument("--profile", help="AWS CLI profile for the starting credentials (an SSO profile is best)")
    p.add_argument("--role-arn", action="append", default=[],
                   help="read-only audit role to assume; repeat for several accounts")
    p.add_argument("--external-id", help="external ID required by the audit role's trust policy")
    p.add_argument("--home-region", default="ap-southeast-1", help="region for global checks and STS")
    p.add_argument("--regions", nargs="+", default=["ap-southeast-1"])
    p.add_argument("--all-regions", action="store_true", help="scan every region enabled in the account")
    p.add_argument("--lanes", nargs="+", choices=["cost", "security"], default=["cost", "security"])
    p.add_argument("--cost-explorer", action="store_true",
                   help="add the month-over-month spend check (Cost Explorer bills USD 0.01 per request)")
    p.add_argument("--out", default="out",
                   help="output folder (default out/, which git ignores; real findings must stay out of git)")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> Path:
    args = parse_args(argv)
    result = scan(args)
    run_dir = Path(args.out) / result["meta"]["run_id"]
    run_dir.mkdir(parents=True, exist_ok=True)
    path = run_dir / "findings.json"
    path.write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
    meta = result["meta"]
    print(f"{len(result['findings'])} findings, {len(meta['errors'])} check errors -> {path}", file=sys.stderr)
    return path


if __name__ == "__main__":
    main()
