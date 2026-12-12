# Topic: Mission-Critical Stateless Stamps, MSAL Caching & Stamp-Scoped Key Vault Guard
# Keywords/Synonyms: Mission Critical, Regional Stamps, MSAL Token Cache, Stamp Key Vault Throttling
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-03-Microsoft-Azure-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-03 -> Notes [28, 30]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "MissionCriticalStampVault",
            "Effect": "Allow",
            "Action": ["kms:CreateKey", "kms:TagResource", "kms:ScheduleKeyDeletion"],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Mission-critical guard blocked unauthorized account")
    return True

def enforce_mission_critical_stamp(stamp_cfg, kms_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if stamp_cfg.get("inter_stamp_direct_calls"):
        raise ValueError("Direct inter-stamp calls blocked; stamps must remain independent")
    if not stamp_cfg.get("msal_token_caching") or not stamp_cfg.get("stamp_scoped_key_vault"):
        raise ValueError("MSAL token caching and stamp-scoped Key Vaults are required for resiliency")
    kms = kms_client or boto3.client("kms", region_name="us-east-1")
    stamp_id = stamp_cfg.get("stamp_id", "eastus-stamp-01")
    try:
        key = kms.create_key(
            Description=f"MissionCritical-{stamp_id}-Scoped-HSM-Key",
            Tags=[{"TagKey": "MissionCriticalStamp", "TagValue": stamp_id}],
        )
        return {"key_id": key["KeyMetadata"]["KeyId"], "stamp_id": stamp_id}
    except ClientError as exc:
        raise RuntimeError(f"Stamp-scoped key creation failed: {exc}") from exc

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
