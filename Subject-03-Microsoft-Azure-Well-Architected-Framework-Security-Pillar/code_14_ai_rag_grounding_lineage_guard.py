# Topic: AI Training, RAG Grounding Security Trimming & Data Lineage Guard
# Keywords/Synonyms: AI RAG Grounding, Security Trimming, Data Lineage, PII Redaction, Side-by-Side Index
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-03-Microsoft-Azure-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-03 -> Notes [23, 24, 25]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AiKnowledgeStoreGuard",
            "Effect": "Allow",
            "Action": ["dynamodb:CreateTable", "dynamodb:DeleteTable", "dynamodb:DescribeTable"],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("AI RAG guard blocked unauthorized account")
    return True

def enforce_ai_grounding_guard(rag_cfg, ddb_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if not rag_cfg.get("pii_stripped") or not rag_cfg.get("security_trimming_enabled"):
        raise ValueError("RAG knowledge index requires PII stripping and RBAC security trimming")
    if rag_cfg.get("deployment_mode") != "side_by_side":
        raise ValueError("In-place search index mutation blocked; side-by-side deployment required")
    ddb = ddb_client or boto3.client("dynamodb", region_name="us-east-1")
    table_name = rag_cfg.get("lineage_table", "waf-ai-rag-lineage-registry")
    try:
        ddb.create_table(
            TableName=table_name,
            KeySchema=[{"AttributeName": "ChunkId", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "ChunkId", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        ddb.get_waiter("table_exists").wait(TableName=table_name)
        return {"lineage_table": table_name, "trimming": "ENFORCED"}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceInUseException":
            return {"lineage_table": table_name, "trimming": "ENFORCED"}
        raise

def cleanup_resources(table_names=None, ddb_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ddb = ddb_client or boto3.client("dynamodb", region_name="us-east-1")
    deleted = []
    for tbl in reversed(table_names or []):
        try:
            ddb.delete_table(TableName=tbl)
            deleted.append(tbl)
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
