"""Offline tests: every check runs against moto's mocked AWS. No real account, no cost."""
import json

import boto3
import pytest

moto = pytest.importorskip("moto")
from moto import mock_aws  # noqa: E402

from checks.common import Ctx, WriteBlocked, read_only_session  # noqa: E402
from checks.cost import checks as cost  # noqa: E402
from checks.security import exposure, iam, trail  # noqa: E402
from report.summarize import render  # noqa: E402
from runner.scan import main as scan_main  # noqa: E402

REGION = "ap-southeast-1"


@pytest.fixture(autouse=True)
def fake_credentials(monkeypatch):
    for key in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", REGION)


def _ctx() -> Ctx:
    session = read_only_session(region_name=REGION)
    account = session.client("sts").get_caller_identity()["Account"]
    return Ctx(session, account, REGION)


@mock_aws
def test_guard_blocks_writes_and_data_reads():
    s3 = read_only_session(region_name=REGION).client("s3")
    with pytest.raises(WriteBlocked):
        s3.create_bucket(Bucket="x", CreateBucketConfiguration={"LocationConstraint": REGION})
    with pytest.raises(WriteBlocked):
        s3.get_object(Bucket="x", Key="y")
    s3.list_buckets()  # reads still work


@mock_aws
def test_cost_checks_find_waste():
    ec2 = boto3.client("ec2", region_name=REGION)
    ec2.create_volume(AvailabilityZone=f"{REGION}a", Size=100, VolumeType="gp3")
    ec2.allocate_address(Domain="vpc")
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="no-lifecycle", CreateBucketConfiguration={"LocationConstraint": REGION})

    ctx = _ctx()
    ebs = cost.unattached_ebs(ctx)
    assert len(ebs) == 1 and ebs[0].monthly_usd == 9.6
    eip = cost.idle_elastic_ips(ctx)
    assert len(eip) == 1 and eip[0].monthly_usd == 3.65
    assert [f.resource for f in cost.s3_without_lifecycle(ctx)] == ["no-lifecycle"]


@mock_aws
def test_security_checks_find_exposure():
    ec2 = boto3.client("ec2", region_name=REGION)
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    sg = ec2.create_security_group(GroupName="open-ssh", Description="t", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=sg,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
    )
    client = boto3.client("iam")
    client.create_policy(
        PolicyName="too-wide",
        PolicyDocument=json.dumps({"Version": "2012-10-17",
                                   "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}),
    )

    ctx = _ctx()
    sgs = [f for f in exposure.open_security_groups(ctx) if f.resource == sg]
    # unattached group: Critical lowered to High
    assert len(sgs) == 1 and sgs[0].severity == "High" and sgs[0].evidence["attached"] is False
    assert any(f.check == "policy_full_admin" for f in iam.admin_policies(ctx))
    assert any(f.check == "cloudtrail_missing" for f in trail.cloudtrail(ctx))


def test_full_admin_detection():
    assert iam._is_full_admin({"Statement": {"Effect": "Allow", "Action": ["*"], "Resource": "*"}})
    assert not iam._is_full_admin({"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]})
    assert not iam._is_full_admin({"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]})


@mock_aws
def test_runner_and_report_end_to_end(tmp_path):
    boto3.client("ec2", region_name=REGION).allocate_address(Domain="vpc")
    path = scan_main(["--regions", REGION, "--home-region", REGION, "--out", str(tmp_path)])
    data = json.loads(path.read_text(encoding="utf-8"))
    assert {f["pillar"] for f in data["findings"]} == {"cost", "security"}
    report = render(data)
    assert "## Security" in report and "## Cost" in report and "## Top actions" in report


@mock_aws
def test_guard_blocks_secret_returning_reads_and_role_pivot():
    session = read_only_session(region_name=REGION)
    with pytest.raises(WriteBlocked):
        session.client("ssm").get_parameter_history(Name="x")
    with pytest.raises(WriteBlocked):
        session.client("lambda").list_functions()
    with pytest.raises(WriteBlocked):
        session.client("sts").assume_role(RoleArn="arn:aws:iam::123456789012:role/x", RoleSessionName="pivot")


@mock_aws
def test_public_acl_downgraded_when_block_public_access_ignores_it():
    s3 = boto3.client("s3", region_name=REGION)
    for name in ("open-acl", "open-acl-blocked"):
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": REGION})
        s3.put_bucket_ownership_controls(Bucket=name, OwnershipControls={"Rules": [{"ObjectOwnership": "ObjectWriter"}]})
        s3.put_public_access_block(Bucket=name, PublicAccessBlockConfiguration={
            "BlockPublicAcls": False, "IgnorePublicAcls": False, "BlockPublicPolicy": False, "RestrictPublicBuckets": False})
        s3.put_bucket_acl(Bucket=name, ACL="public-read")
    s3.put_public_access_block(Bucket="open-acl-blocked", PublicAccessBlockConfiguration={
        "BlockPublicAcls": False, "IgnorePublicAcls": True, "BlockPublicPolicy": False, "RestrictPublicBuckets": False})

    found = {(f.resource, f.check): f.severity for f in exposure.s3_public(_ctx())}
    assert found[("open-acl", "s3_public_acl")] == "Critical"
    assert found[("open-acl-blocked", "s3_public_acl_blocked")] == "Medium"
    assert ("open-acl-blocked", "s3_public_acl") not in found


class _DeniedOnce:
    """Fake S3 client: every call works except reads of one bucket, which raise AccessDenied."""

    def __init__(self, real, denied):
        self.real, self.denied = real, denied

    def __getattr__(self, name):
        method = getattr(self.real, name)

        def call(**kwargs):
            if kwargs.get("Bucket") == self.denied:
                from botocore.exceptions import ClientError
                raise ClientError({"Error": {"Code": "AccessDenied"}}, name)
            return method(**kwargs)

        return call if name != "get_paginator" else method


@mock_aws
def test_one_unreadable_bucket_does_not_hide_the_others():
    s3 = boto3.client("s3", region_name=REGION)
    for name in ("a-locked", "b-open"):
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": REGION})
        s3.put_bucket_ownership_controls(Bucket=name, OwnershipControls={"Rules": [{"ObjectOwnership": "ObjectWriter"}]})
        s3.put_public_access_block(Bucket=name, PublicAccessBlockConfiguration={
            "BlockPublicAcls": False, "IgnorePublicAcls": False, "BlockPublicPolicy": False, "RestrictPublicBuckets": False})
    s3.put_bucket_acl(Bucket="b-open", ACL="public-read")
    ctx = _ctx()
    ctx._clients[("s3", REGION)] = _DeniedOnce(ctx.client("s3"), "a-locked")

    findings = exposure.s3_public(ctx)
    assert any(f.resource == "b-open" and f.severity == "Critical" for f in findings)
    assert [e["resource"] for e in ctx.errors] == ["a-locked"]


def test_notaction_policy_is_near_admin():
    doc = {"Statement": [{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}]}
    assert iam._admin_kind(doc) == "notaction"


def test_trail_management_event_selectors():
    assert trail._logs_all_management_events({"EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": True}]})
    assert not trail._logs_all_management_events({"EventSelectors": [{"ReadWriteType": "WriteOnly", "IncludeManagementEvents": True}]})
    assert trail._logs_all_management_events({"AdvancedEventSelectors": [
        {"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Management"]}]}]})


def test_report_marks_incomplete_scan():
    data = {"meta": {"run_id": "r", "accounts": ["123456789012"], "regions": [REGION], "lanes": ["security"],
                     "errors": [{"account": "123456789012", "region": REGION, "check": "s3_public",
                                 "resource": "", "error": "ExpiredToken"}]},
            "findings": []}
    report = render(data)
    assert "Incomplete scan" in report and "No security findings (results incomplete" in report
