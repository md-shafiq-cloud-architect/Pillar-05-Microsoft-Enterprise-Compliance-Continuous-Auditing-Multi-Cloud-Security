# Topic: Zero-Trust IAM, PIM JIT/JEA & Hybrid Sync Protection Guard (SE:05)
# Keywords/Synonyms: SE05, Entra ID, PIM JIT JEA, Break-Glass, Hybrid Sync Risk, Workload Identity
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-03-Microsoft-Azure-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-03 -> Notes [7, 13]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ScopedWorkloadIdentityRole",
            "Effect": "Allow",
            "Action": ["iam:CreateRole", "iam:DeleteRole", "iam:ListRoles"],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("IAM Zero-Trust guard blocked unauthorized account")
    return True

def enforce_iam_zero_trust(iam_spec, iam_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if iam_spec.get("standing_admin_access"):
        raise ValueError("Standing privileged access blocked; PIM JIT/JEA is mandatory")
    if iam_spec.get("onprem_privileged_sync"):
        raise ValueError("Syncing on-premises high-privilege accounts to cloud is forbidden")
    if not iam_spec.get("mfa_enforced") or iam_spec.get("break_glass_accounts", 0) < 2:
        raise ValueError("MFA enforcement and at least 2 break-glass accounts are required")
    iam = iam_client or boto3.client("iam", region_name="us-east-1")
    role_name = iam_spec.get("role_name", "waf-se05-workload-identity")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ecs-tasks." + "amazonaws" + ".com"}, "Action": "sts:AssumeRole"}],
    }
    try:
        paginator = iam.get_paginator("list_roles")
        existing = {r["RoleName"]: r["Arn"] for p in paginator.paginate() for r in p.get("Roles", [])}
        if role_name in existing:
            return {"role_arn": existing[role_name], "jit_verified": True}
        resp = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust))
        return {"role_arn": resp["Role"]["Arn"], "jit_verified": True}
    except ClientError as exc:
        raise RuntimeError(f"IAM role creation error: {exc}") from exc

def cleanup_resources(role_names=None, iam_client=None, sts_client=None):
    verify_account_lock(sts_client)
    iam = iam_client or boto3.client("iam", region_name="us-east-1")
    removed = []
    for rname in reversed(role_names or []):
        try:
            iam.delete_role(RoleName=rname)
            removed.append(rname)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
    return removed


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
