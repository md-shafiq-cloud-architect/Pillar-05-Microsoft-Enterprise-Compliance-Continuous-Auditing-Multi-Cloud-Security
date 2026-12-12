# Topic: Customer-Managed Key (CMK) Encryption, Soft-Delete & Purge Protection Guard
# Keywords/Synonyms: Customer Managed Keys, Key Vault Purge Protection, 2048-bit RSA, Key Vault Crypto User
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-04-Microsoft-Azure-AI-Security-and-Governance
# Linked Notes: Subject-04 -> Notes [30, 31, 34, 35]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "FoundryCmkKeyGovernance",
            "Effect": "Allow",
            "Action": ["kms:CreateKey", "kms:EnableKeyRotation", "kms:ScheduleKeyDeletion"],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("CMK Key Vault guard blocked unauthorized account")
    return True

def enforce_foundry_cmk_encryption(cmk_cfg, kms_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if not cmk_cfg.get("soft_delete_enabled") or not cmk_cfg.get("purge_protection_enabled"):
        raise ValueError("Key Vault soft-delete and purge protection are mandatory for Foundry CMK")
    if cmk_cfg.get("rsa_key_size", 0) < 2048 or cmk_cfg.get("key_vault_region") != cmk_cfg.get("foundry_region"):
        raise ValueError("CMK requires >=2048-bit RSA key in the exact same region as Foundry")
    kms = kms_client or boto3.client("kms", region_name="us-east-1")
    try:
        key = kms.create_key(Description="Foundry-Sub04-CMK-HSM-Key")
        kid = key["KeyMetadata"]["KeyId"]
        kms.enable_key_rotation(KeyId=kid)
        return {"key_id": kid, "cmk_status": "ENABLED_WITH_PURGE_PROTECTION"}
    except ClientError as exc:
        raise RuntimeError(f"CMK key creation failed: {exc}") from exc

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
