"""Security lane, IAM: root account, users, MFA, access keys, admin policies."""
from __future__ import annotations

import csv
import datetime as dt
import io
import time

from checks.common import Ctx, Finding, days_between

KEY_MAX_AGE_DAYS = 90
KEY_UNUSED_DAYS = 90
ROOT_RECENT_DAYS = 30
ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"


def _date(value: str) -> dt.datetime | None:
    if not value or value in ("N/A", "no_information", "not_supported"):
        return None
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))


def _true(value: str) -> bool:
    return value.lower() == "true"


def _credential_report(ctx: Ctx) -> list[dict[str, str]]:
    iam = ctx.client("iam")
    for _ in range(15):
        if iam.generate_credential_report()["State"] == "COMPLETE":
            break
        time.sleep(2)
    content = iam.get_credential_report()["Content"]
    return list(csv.DictReader(io.StringIO(content.decode("utf-8"))))


def credential_report(ctx: Ctx) -> list[Finding]:
    """Global check: root keys and MFA, user MFA, key age and key use, from the IAM credential report."""
    findings = []

    def add(resource: str, severity: str, check: str, detail: str, fix: str, **evidence) -> None:
        findings.append(
            ctx.finding(
                pillar="security",
                check=check,
                region="global",
                resource=resource,
                severity=severity,
                detail=detail,
                recommendation=fix,
                evidence=evidence,
            )
        )

    for row in _credential_report(ctx):
        user = row["user"]
        if user == "<root_account>":
            for n in ("1", "2"):
                if _true(row[f"access_key_{n}_active"]):
                    add("root", "Critical", "root_access_key", "The root user has an active access key.",
                        "Delete the root access key; use IAM roles instead.")
            if not _true(row["mfa_active"]):
                add("root", "Critical", "root_mfa", "The root user has no MFA.", "Turn on MFA for root now.")
            last_used = _date(row.get("password_last_used", ""))
            if last_used and days_between(last_used, ctx.now) <= ROOT_RECENT_DAYS:
                add("root", "Medium", "root_recent_use",
                    f"The root user signed in {days_between(last_used, ctx.now)} days ago.",
                    "Use root only for tasks that need it; check CloudTrail for why.",
                    last_used=last_used.date().isoformat())
            continue

        if _true(row["password_enabled"]) and not _true(row["mfa_active"]):
            add(user, "High", "user_mfa", f"User {user} can sign in to the console without MFA.",
                "Require MFA (or move the person to IAM Identity Center).")

        for n in ("1", "2"):
            if not _true(row[f"access_key_{n}_active"]):
                continue
            rotated = _date(row[f"access_key_{n}_last_rotated"])
            used = _date(row[f"access_key_{n}_last_used_date"])
            age = days_between(rotated, ctx.now) if rotated else None
            idle = days_between(used, ctx.now) if used else None
            if used is None and age is not None and age > KEY_UNUSED_DAYS:
                add(f"{user}/key{n}", "Medium", "access_key_unused",
                    f"Access key {n} of {user} is {age} days old and was never used.",
                    "Deactivate it, wait, then delete it.", age_days=age)
            elif idle is not None and idle > KEY_UNUSED_DAYS:
                add(f"{user}/key{n}", "Medium", "access_key_unused",
                    f"Access key {n} of {user} was last used {idle} days ago.",
                    "Deactivate it, wait, then delete it.", idle_days=idle)
            elif age is not None and age > KEY_MAX_AGE_DAYS:
                add(f"{user}/key{n}", "Medium", "access_key_old",
                    f"Access key {n} of {user} is {age} days old.",
                    "Rotate it, or replace the key with a role.", age_days=age)
    return findings


def _statements(document: dict) -> list[dict]:
    statements = document.get("Statement", [])
    return statements if isinstance(statements, list) else [statements]


def _as_list(value) -> list:
    return value if isinstance(value, list) else [value]


def _admin_kind(document: dict) -> str | None:
    """'full' for Action * on Resource *, 'notaction' for Allow + NotAction on Resource * (near-admin)."""
    kind = None
    for st in _statements(document):
        if st.get("Effect") != "Allow" or "*" not in _as_list(st.get("Resource", [])):
            continue
        if "*" in _as_list(st.get("Action", [])):
            return "full"
        if "NotAction" in st:
            kind = "notaction"
    return kind


def _is_full_admin(document: dict) -> bool:
    return _admin_kind(document) == "full"


def admin_policies(ctx: Ctx) -> list[Finding]:
    """Global check: customer policies that allow *:*, and AdministratorAccess attached straight to users."""
    iam = ctx.client("iam")
    findings = []
    for page in iam.get_paginator("list_policies").paginate(Scope="Local"):
        for policy in page["Policies"]:
            version = iam.get_policy_version(PolicyArn=policy["Arn"], VersionId=policy["DefaultVersionId"])
            kind = _admin_kind(version["PolicyVersion"]["Document"])
            if kind is None:
                continue
            grant = ("allows every action on every resource" if kind == "full"
                     else "allows everything except a NotAction list, on every resource")
            findings.append(
                ctx.finding(
                    pillar="security",
                    check="policy_full_admin" if kind == "full" else "policy_notaction_admin",
                    region="global",
                    resource=policy["Arn"],
                    severity="High",
                    detail=f"Customer policy {policy['PolicyName']} {grant} "
                    f"and is attached {policy.get('AttachmentCount', 0)} times.",
                    recommendation="Replace with least-privilege actions, or use AdministratorAccess on a role only.",
                )
            )
    users = []
    for page in iam.get_paginator("list_entities_for_policy").paginate(PolicyArn=ADMIN_POLICY_ARN, EntityFilter="User"):
        users += page.get("PolicyUsers", [])
    for user in users:
        findings.append(
            ctx.finding(
                pillar="security",
                check="user_direct_admin",
                region="global",
                resource=user["UserName"],
                severity="Medium",
                detail=f"AdministratorAccess is attached directly to user {user['UserName']}.",
                recommendation="Grant admin through a role or group with MFA, not on the user.",
            )
        )
    return findings
