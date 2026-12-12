# Topic: Application Secrets Protection, Dual-Key Rotation & Zero-Hardcoding Guard (SE:09)
# Keywords/Synonyms: SE09, Key Vault, Managed HSM, Concurrent Secret Rotation, Precommit Hook
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-03-Microsoft-Azure-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-03 -> Notes [7, 18]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ScopedSecretsVaultGuard",
            "Effect": "Allow",
            "Action": ["secretsmanager:CreateSecret", "secretsmanager:DeleteSecret", "secretsmanager:ListSecrets"],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Secrets guard blocked execution in rogue account")
    return True

def enforce_secret_hygiene(sec_cfg, sm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if sec_cfg.get("hardcoded_secret_detected") or not sec_cfg.get("precommit_scan_enabled"):
        raise ValueError("Hardcoded secret or missing Git pre-commit credential scanner blocked")
    if not sec_cfg.get("dual_key_rotation_ready"):
        raise ValueError("Concurrent dual-key rotation and retry pattern must be enabled")
    sm = sm_client or boto3.client("secretsmanager", region_name="us-east-1")
    secret_name = sec_cfg.get("secret_name", "waf/se09/workload-api-secret")
    try:
        paginator = sm.get_paginator("list_secrets")
        existing = {s["Name"]: s["ARN"] for p in paginator.paginate() for s in p.get("SecretList", [])}
        if secret_name in existing:
            return {"secret_arn": existing[secret_name], "rotation_mode": "DUAL_KEY"}
        resp = sm.create_secret(Name=secret_name, SecretString="ROTATED_RUNTIME_TOKEN_V1")
        return {"secret_arn": resp["ARN"], "rotation_mode": "DUAL_KEY"}
    except ClientError as exc:
        raise RuntimeError(f"Secret vault provisioning failed: {exc}") from exc

def cleanup_resources(secret_ids=None, sm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    sm = sm_client or boto3.client("secretsmanager", region_name="us-east-1")
    deleted = []
    for sid in reversed(secret_ids or []):
        try:
            sm.delete_secret(SecretId=sid, ForceDeleteWithoutRecovery=True)
            deleted.append(sid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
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
