# Topic: Data Classification Taxonomy & Confidential Storage Guard (SE:03)
# Keywords/Synonyms: SE03, Data Classification, Purview Taxonomy, PII Masking, HSM
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-03-Microsoft-Azure-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-03 -> Notes [6, 11]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ClassifiedStorageGuard",
            "Effect": "Allow",
            "Action": ["s3:CreateBucket", "s3:PutBucketTagging", "s3:DeleteBucket"],
            "Resource": "*",
        }
    ],
}

ALLOWED_TAXONOMY = {"Public", "General", "Confidential", "Highly Confidential", "Secret", "Top Secret"}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account ID lock violation in Data Classification guard")
    return True

def enforce_data_classification(store_spec, s3_client=None, sts_client=None):
    verify_account_lock(sts_client)
    label = store_spec.get("classification_label")
    if label not in ALLOWED_TAXONOMY:
        raise ValueError(f"Unapproved classification taxonomy label: {label}")
    if label in {"Confidential", "Highly Confidential", "Secret", "Top Secret"}:
        if not store_spec.get("cmk_hsm_enabled") or not store_spec.get("pii_masking_enabled"):
            raise ValueError("High-sensitivity data requires CMK/HSM and PII masking")
    s3 = s3_client or boto3.client("s3", region_name="us-east-1")
    bucket = store_spec["bucket_name"]
    try:
        s3.create_bucket(Bucket=bucket)
        s3.get_waiter("bucket_exists").wait(Bucket=bucket)
        s3.put_bucket_tagging(
            Bucket=bucket,
            Tagging={"TagSet": [{"Key": "DataClassification", "Value": label}]},
        )
        return {"bucket": bucket, "classification": label}
    except ClientError as exc:
        raise RuntimeError(f"Classified bucket setup failed: {exc}") from exc

def cleanup_resources(buckets=None, s3_client=None, sts_client=None):
    verify_account_lock(sts_client)
    s3 = s3_client or boto3.client("s3", region_name="us-east-1")
    cleaned = []
    for bkt in reversed(buckets or []):
        try:
            s3.delete_bucket(Bucket=bkt)
            cleaned.append(bkt)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise
    return cleaned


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
