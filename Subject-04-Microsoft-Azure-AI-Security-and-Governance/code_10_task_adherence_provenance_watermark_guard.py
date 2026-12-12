# Topic: Agentic Task Adherence HITL, Protected Material & C2PA Provenance Watermark Guard
# Keywords/Synonyms: Task Adherence, Protected Material Code, Text Watermarking, C2PA Provenance
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-04-Microsoft-Azure-AI-Security-and-Governance
# Linked Notes: Subject-04 -> Notes [17, 18, 21, 22]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "TaskAdherenceHitlQueue",
            "Effect": "Allow",
            "Action": ["sqs:CreateQueue", "sqs:DeleteQueue"],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Task adherence guard blocked unauthorized account")
    return True

def enforce_adherence_and_provenance(cfg, sqs_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if cfg.get("task_risk_detected") and not cfg.get("hitl_escalation_enabled"):
        raise ValueError("Misaligned tool call (taskRiskDetected=True) requires HITL escalation")
    if cfg.get("text_watermarking_mode") not in {"RequestControlled", "AlwaysEnabled"}:
        raise ValueError("GPT textWatermarking must be RequestControlled or AlwaysEnabled")
    if not cfg.get("c2pa_provenance_verified"):
        raise ValueError("Generated media/documents must pass C2PA Content Credentials verification")
    sqs = sqs_client or boto3.client("sqs", region_name="us-east-1")
    qname = cfg.get("hitl_queue", "foundry-sub04-task-adherence-hitl")
    try:
        resp = sqs.create_queue(QueueName=qname)
        return {"hitl_queue_url": resp["QueueUrl"], "watermarking": cfg["text_watermarking_mode"]}
    except ClientError as exc:
        raise RuntimeError(f"Task adherence queue creation failed: {exc}") from exc

def cleanup_resources(queue_urls=None, sqs_client=None, sts_client=None):
    verify_account_lock(sts_client)
    sqs = sqs_client or boto3.client("sqs", region_name="us-east-1")
    deleted = []
    for qurl in reversed(queue_urls or []):
        try:
            sqs.delete_queue(QueueUrl=qurl)
            deleted.append(qurl)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue":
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
