# Topic: 3-Stage Data Encryption (Rest, Transit TLS 1.2+, In-Use TEE) Guard (SE:07)
# Keywords/Synonyms: SE07, Encryption at Rest Transit In Use, TLS 1.2, CMK HSM, Confidential Computing
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-03-Microsoft-Azure-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-03 -> Notes [7, 16]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EncryptionKeyGovernance",
            "Effect": "Allow",
            "Action": ["kms:CreateKey", "kms:EnableKeyRotation", "kms:ScheduleKeyDeletion"],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Encryption guard rejected unauthorized account")
    return True

def enforce_three_stage_encryption(enc_cfg, kms_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if enc_cfg.get("min_tls_version") not in {"1.2", "1.3"}:
        raise ValueError("Legacy TLS (<1.2) blocked; minimum TLS 1.2/1.3 required")
    if enc_cfg.get("hash_algorithm") not in {"SHA-256", "SHA-384", "SHA-512"}:
        raise ValueError("Weak hashing algorithm blocked; use SHA-256/384/512")
    if enc_cfg.get("confidential_workload") and not enc_cfg.get("tee_attestation_verified"):
        raise ValueError("Confidential workload requires verified TEE hardware attestation")
    kms = kms_client or boto3.client("kms", region_name="us-east-1")
    try:
        key = kms.create_key(Description="SE07-CMK-KEK-Encryption-Key")
        key_id = key["KeyMetadata"]["KeyId"]
        kms.enable_key_rotation(KeyId=key_id)
        return {"key_id": key_id, "rotation": "ENABLED"}
    except ClientError as exc:
        raise RuntimeError(f"CMK rotation setup failed: {exc}") from exc

def cleanup_resources(key_ids=None, kms_client=None, sts_client=None):
    verify_account_lock(sts_client)
    kms = kms_client or boto3.client("kms", region_name="us-east-1")
    retired = []
    for kid in reversed(key_ids or []):
        try:
            kms.schedule_key_deletion(KeyId=kid, PendingWindowInDays=7)
            retired.append(kid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
    return retired
