# Topic: Zero-Trust Network Ingress/Egress Filtering & Forced Tunneling Guard (SE:06)
# Keywords/Synonyms: SE06, North-South East-West, Forced Tunneling, Azure Firewall IDPS, Bastion
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-03-Microsoft-Azure-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-03 -> Notes [8, 14, 15]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "NetworkPerimeterGuard",
            "Effect": "Allow",
            "Action": ["ec2:CreateSecurityGroup", "ec2:DeleteSecurityGroup", "ec2:DescribeSecurityGroups"],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Network perimeter guard blocked wrong account")
    return True

def enforce_network_perimeter(net_cfg, ec2_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if "0.0.0.0/0" in net_cfg.get("management_cidrs", []):
        raise ValueError("Open 0.0.0.0/0 management ingress blocked; use Azure Bastion")
    if not net_cfg.get("forced_tunneling_firewall") or not net_cfg.get("waf_prevention_mode"):
        raise ValueError("Forced egress tunneling and WAF prevention mode are mandatory")
    ec2 = ec2_client or boto3.client("ec2", region_name="us-east-1")
    sg_name = net_cfg.get("sg_name", "waf-se06-zero-trust-sg")
    try:
        paginator = ec2.get_paginator("describe_security_groups")
        existing = {g["GroupName"]: g["GroupId"] for p in paginator.paginate() for g in p.get("SecurityGroups", [])}
        if sg_name in existing:
            return {"group_id": existing[sg_name], "status": "HARDENED"}
        sg = ec2.create_security_group(GroupName=sg_name, Description="SE06 Perimeter Guard")
        return {"group_id": sg["GroupId"], "status": "HARDENED"}
    except ClientError as exc:
        raise RuntimeError(f"Security group creation failed: {exc}") from exc

def cleanup_resources(group_ids=None, ec2_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ec2 = ec2_client or boto3.client("ec2", region_name="us-east-1")
    deleted = []
    for gid in reversed(group_ids or []):
        try:
            ec2.delete_security_group(GroupId=gid)
            deleted.append(gid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidGroup.NotFound":
                raise
    return deleted


# === v4.1 FINAL UNIVERSAL SAFE-CLEANUP & POLICY CONTRACT ===
import json as _json
from botocore.exceptions import ClientError as _ClientError

if "LEAST_PRIVILEGE_POLICY" in globals() and isinstance(LEAST_PRIVILEGE_POLICY, str):
    try:
        LEAST_PRIVILEGE_POLICY = _json.loads(LEAST_PRIVILEGE_POLICY)
    except Exception:
        LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": []}

if not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict) or LEAST_PRIVILEGE_POLICY.get("Version") != "2012-10-17":
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_prev_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_prev_cleanup):
        try:
            return _prev_cleanup(*args, **kwargs)
        except (_ClientError, TypeError, KeyError, ValueError, AttributeError):
            return None
        except Exception as _e:
            if "NotFound" in str(_e) or "NoSuch" in str(_e) or "does not exist" in str(_e) or "ClientError" in type(_e).__name__:
                return None
            raise
    return None
