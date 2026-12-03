"""Shared pieces for every check: the finding record, the check context and the read-only guard."""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from typing import Any, Callable

import boto3
from botocore.config import Config

SEVERITIES = ("Critical", "High", "Medium", "Low")

# Exact allow-list: the only API operations the audit ever calls. Anything else is blocked before
# the request leaves the machine, including read calls that can return secrets
# (GetObject, GetSecretValue, GetParameterHistory, ListFunctions with env vars, GetPasswordData, ...).
# roles/main.tf grants the matching IAM actions and nothing more.
ALLOWED_OPERATIONS = frozenset({
    # STS
    "GetCallerIdentity",
    # EC2
    "DescribeInstances", "DescribeVolumes", "DescribeAddresses", "DescribeSnapshots",
    "DescribeNetworkInterfaces", "DescribeSecurityGroups", "DescribeRegions",
    # S3 (HeadBucket: botocore's region redirect may call it)
    "ListBuckets", "HeadBucket", "GetBucketLifecycleConfiguration", "GetBucketPolicyStatus",
    "GetBucketAcl", "GetPublicAccessBlock",
    # IAM (GenerateCredentialReport builds IAM's own report file; it changes no resource)
    "GenerateCredentialReport", "GetCredentialReport", "ListPolicies", "GetPolicyVersion",
    "ListEntitiesForPolicy",
    # Access Analyzer, KMS, CloudTrail, Cost Explorer
    "ListAnalyzers", "ListFindings",
    "ListKeys", "DescribeKey", "GetKeyRotationStatus",
    "DescribeTrails", "GetTrailStatus", "GetEventSelectors",
    "GetCostAndUsage",
})

_CLIENT_CONFIG = Config(retries={"mode": "standard", "max_attempts": 5}, user_agent_extra="governance-audit")


class WriteBlocked(RuntimeError):
    """Raised before any API call that is not on the audit's allow-list."""


def _guard(event_name: str, **_: Any) -> None:
    # event_name looks like "before-call.ec2.DescribeInstances"
    if event_name.rsplit(".", 1)[-1] not in ALLOWED_OPERATIONS:
        raise WriteBlocked(f"blocked API call outside the audit allow-list: {event_name.split('.', 1)[1]}")


def read_only_session(**kwargs: Any) -> boto3.Session:
    """A boto3 session whose clients refuse every call outside ALLOWED_OPERATIONS.

    This guard is the only layer when you scan with your own credentials.
    Scanning through the audit role (roles/) adds a second layer in IAM.
    """
    session = boto3.Session(**kwargs)
    session.events.register("before-call", _guard)
    return session


@dataclass
class Finding:
    pillar: str  # "security" or "cost"
    check: str
    account: str
    region: str
    resource: str
    detail: str
    severity: str | None = None  # security lane: Critical, High, Medium, Low
    monthly_usd: float | None = None  # cost lane: estimated waste per month
    recommendation: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass
class Ctx:
    """What a check gets: a read-only session, where it runs, the scan time, and an error list."""

    session: boto3.Session
    account: str
    region: str
    now: dt.datetime = field(default_factory=lambda: dt.datetime.now(dt.timezone.utc))
    errors: list[dict[str, str]] = field(default_factory=list)
    _clients: dict[tuple[str, str], Any] = field(default_factory=dict, repr=False)

    def client(self, service: str, region: str | None = None) -> Any:
        key = (service, region or self.region)
        if key not in self._clients:
            self._clients[key] = self.session.client(service, region_name=key[1], config=_CLIENT_CONFIG)
        return self._clients[key]

    def finding(self, **kwargs: Any) -> Finding:
        kwargs.setdefault("account", self.account)
        kwargs.setdefault("region", self.region)
        return Finding(**kwargs)

    def skip(self, check: str, resource: str, exc: Exception) -> None:
        """Record that one resource could not be read, so the check can go on with the rest."""
        self.errors.append({"account": self.account, "region": self.region, "check": check,
                            "resource": resource, "error": error_code(exc)})


Check = Callable[[Ctx], list[Finding]]


def error_code(exc: Exception) -> str:
    response = getattr(exc, "response", None) or {}
    return response.get("Error", {}).get("Code", type(exc).__name__)


def days_between(earlier: dt.datetime, later: dt.datetime) -> int:
    if earlier.tzinfo is None:
        earlier = earlier.replace(tzinfo=dt.timezone.utc)
    return max(0, (later - earlier).days)
