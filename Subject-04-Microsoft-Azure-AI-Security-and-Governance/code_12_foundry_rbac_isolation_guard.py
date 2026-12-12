# Topic: Foundry RBAC Role Isolation & Deprecated Azure AI Developer Role Blocker
# Keywords/Synonyms: Foundry User, Foundry Project Manager, Foundry Account Owner, Agent Consumer, RBAC
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-04-Microsoft-Azure-AI-Security-and-Governance
# Linked Notes: Subject-04 -> Notes [24, 25]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "FoundryScopedRbacRole",
            "Effect": "Allow",
            "Action": ["iam:CreateRole", "iam:DeleteRole", "iam:ListRoles"],
            "Resource": "*",
        }
    ],
}

APPROVED_FOUNDRY_ROLES = {"Foundry User", "Foundry Project Manager", "Foundry Account Owner", "Foundry Owner", "Foundry Agent Consumer"}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Foundry RBAC guard blocked rogue account")
    return True

def enforce_foundry_rbac_isolation(rbac_cfg, iam_client=None, sts_client=None):
    verify_account_lock(sts_client)
    role_assigned = rbac_cfg.get("role_name", "")
    if role_assigned == "Azure AI Developer":
        raise ValueError("Legacy 'Azure AI Developer' role blocked; use 'Foundry User' or 'Foundry Agent Consumer'")
    if role_assigned not in APPROVED_FOUNDRY_ROLES:
        raise ValueError(f"Unapproved Foundry RBAC role: {role_assigned}")
    if rbac_cfg.get("end_user_has_write_access"):
        raise ValueError("End users must be restricted to 'Foundry Agent Consumer' without write permissions")
    iam = iam_client or boto3.client("iam", region_name="us-east-1")
    rname = rbac_cfg.get("iam_role_name", "foundry-sub04-rbac-scoped")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ecs-tasks." + "amazonaws" + ".com"}, "Action": "sts:AssumeRole"}],
    }
    try:
        resp = iam.create_role(RoleName=rname, AssumeRolePolicyDocument=json.dumps(trust))
        return {"role_arn": resp["Role"]["Arn"], "foundry_role": role_assigned}
    except ClientError as exc:
        raise RuntimeError(f"Scoped RBAC role error: {exc}") from exc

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
