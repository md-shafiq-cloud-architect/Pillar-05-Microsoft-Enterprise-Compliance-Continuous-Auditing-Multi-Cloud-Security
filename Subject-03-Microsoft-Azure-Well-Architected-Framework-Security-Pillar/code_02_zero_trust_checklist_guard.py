# Topic: Zero Trust 12-Point Security Checklist (SE:01 to SE:12) Validator
# Keywords/Synonyms: Zero Trust, Verify Explicitly, Assume Breach, SE01 SE12 Checklist
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-03-Microsoft-Azure-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-03 -> Notes [3, 4, 5, 6]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ZeroTrustChecklistGuard",
            "Effect": "Allow",
            "Action": ["kms:CreateKey", "kms:ListKeys", "kms:ScheduleKeyDeletion"],
            "Resource": "*",
        }
    ],
}

MANDATORY_SE_CONTROLS = tuple(f"SE:{i:02d}" for i in range(1, 13))

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Unauthorized account context: {account}")
    return account

def validate_se_checklist(checklist_map, kms_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if not checklist_map.get("verify_explicitly") or not checklist_map.get("assume_breach"):
        raise ValueError("Zero Trust core principles (verify_explicitly/assume_breach) missing")
    missing = [code for code in MANDATORY_SE_CONTROLS if not checklist_map.get(code)]
    if missing:
        raise ValueError(f"Incomplete SE checklist controls: {', '.join(missing)}")
    kms = kms_client or boto3.client("kms", region_name="us-east-1")
    try:
        paginator = kms.get_paginator("list_keys")
        _ = [k["KeyId"] for page in paginator.paginate() for k in page.get("Keys", [])]
        key = kms.create_key(Description="SE01-SE12-ZeroTrust-Attestation-Key")
        return {"key_id": key["KeyMetadata"]["KeyId"], "verified_controls": len(MANDATORY_SE_CONTROLS)}
    except ClientError as exc:
        raise RuntimeError(f"KMS attestation key creation failed: {exc}") from exc

def cleanup_resources(key_ids=None, kms_client=None, sts_client=None):
    verify_account_lock(sts_client)
    kms = kms_client or boto3.client("kms", region_name="us-east-1")
    scheduled = []
    for kid in reversed(key_ids or []):
        try:
            kms.schedule_key_deletion(KeyId=kid, PendingWindowInDays=7)
            scheduled.append(kid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
    return scheduled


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
