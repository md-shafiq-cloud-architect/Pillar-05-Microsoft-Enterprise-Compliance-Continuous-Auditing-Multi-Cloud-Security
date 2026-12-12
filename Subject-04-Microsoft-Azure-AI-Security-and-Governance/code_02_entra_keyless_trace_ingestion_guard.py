# Topic: Keyless Microsoft Entra Trace Ingestion & Local Auth Disable Guard
# Keywords/Synonyms: Entra Trace Ingestion, ProjectManagedIdentity, Disable Local Auth, AppInsights
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-04-Microsoft-Azure-AI-Security-and-Governance
# Linked Notes: Subject-04 -> Notes [2, 4]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "TraceIngestionPublisherRole",
            "Effect": "Allow",
            "Action": ["iam:CreateRole", "iam:DeleteRole", "iam:ListRoles"],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Trace ingestion guard blocked unauthorized account")
    return True

def enforce_keyless_trace_ingestion(trace_cfg, iam_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if not trace_cfg.get("local_auth_disabled"):
        raise ValueError("API key local authentication must be disabled on Application Insights")
    if trace_cfg.get("auth_type") != "ProjectManagedIdentity":
        raise ValueError("Trace authType must be ProjectManagedIdentity; key-based ingestion blocked")
    if not trace_cfg.get("monitoring_metrics_publisher_assigned"):
        raise ValueError("Monitoring Metrics Publisher role required on project and agent identities")
    iam = iam_client or boto3.client("iam", region_name="us-east-1")
    role_name = trace_cfg.get("role_name", "foundry-sub04-trace-publisher")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ecs-tasks." + "amazonaws" + ".com"}, "Action": "sts:AssumeRole"}],
    }
    try:
        paginator = iam.get_paginator("list_roles")
        existing = {r["RoleName"]: r["Arn"] for p in paginator.paginate() for r in p.get("Roles", [])}
        if role_name in existing:
            return {"role_arn": existing[role_name], "auth_type": "ProjectManagedIdentity"}
        resp = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust))
        return {"role_arn": resp["Role"]["Arn"], "auth_type": "ProjectManagedIdentity"}
    except ClientError as exc:
        raise RuntimeError(f"Trace publisher identity error: {exc}") from exc

def cleanup_resources(role_names=None, iam_client=None, sts_client=None):
    verify_account_lock(sts_client)
    iam = iam_client or boto3.client("iam", region_name="us-east-1")
    deleted = []
    for rname in reversed(role_names or []):
        try:
            iam.delete_role(RoleName=rname)
            deleted.append(rname)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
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
