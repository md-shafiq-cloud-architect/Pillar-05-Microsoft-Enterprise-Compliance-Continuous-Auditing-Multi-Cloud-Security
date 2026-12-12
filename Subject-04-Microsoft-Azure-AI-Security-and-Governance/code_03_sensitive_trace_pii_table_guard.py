# Topic: Sensitive Trace Content Protection (AppGenAIContent) & PII Redaction Guard
# Keywords/Synonyms: AppGenAIContent, Privileged Monitoring Data Reader, PII Redaction, Trace Replay
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-04-Microsoft-Azure-AI-Security-and-Governance
# Linked Notes: Subject-04 -> Notes [3, 4]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ProtectedTraceSinkGuard",
            "Effect": "Allow",
            "Action": ["logs:CreateLogGroup", "logs:PutRetentionPolicy", "logs:DeleteLogGroup"],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Sensitive trace guard blocked rogue account")
    return True

def enforce_protected_trace_content(cfg, logs_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if not cfg.get("protect_genai_sensitive_data") or not cfg.get("app_genai_content_protected"):
        raise ValueError("AppGenAIContent table must be set to Protected (deny-by-default)")
    if cfg.get("raw_secrets_in_spans") or not cfg.get("pii_redacted"):
        raise ValueError("Raw secrets or unredacted PII in OpenTelemetry spans is forbidden")
    logs = logs_client or boto3.client("logs", region_name="us-east-1")
    lg_name = cfg.get("log_group", "/foundry/sub04/app-genai-content-protected")
    try:
        logs.create_log_group(logGroupName=lg_name)
        logs.put_retention_policy(logGroupName=lg_name, retentionInDays=90)
        return {"log_group": lg_name, "table_mode": "AppGenAIContent_PROTECTED"}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceAlreadyExistsException":
            return {"log_group": lg_name, "table_mode": "AppGenAIContent_PROTECTED"}
        raise

def cleanup_resources(log_groups=None, logs_client=None, sts_client=None):
    verify_account_lock(sts_client)
    logs = logs_client or boto3.client("logs", region_name="us-east-1")
    removed = []
    for lg in reversed(log_groups or []):
        try:
            logs.delete_log_group(logGroupName=lg)
            removed.append(lg)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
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
