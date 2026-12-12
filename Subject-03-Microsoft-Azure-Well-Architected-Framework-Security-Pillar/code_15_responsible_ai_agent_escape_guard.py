# Topic: Responsible AI Content Safety, Agentic Escape Hatches & RTBF Guard
# Keywords/Synonyms: Responsible AI, Agentic Guardrails, Human in the Loop, Content Safety, RTBF
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-03-Microsoft-Azure-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-03 -> Notes [26]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AgenticSafetyAuditQueue",
            "Effect": "Allow",
            "Action": ["sqs:CreateQueue", "sqs:DeleteQueue", "sqs:GetQueueUrl"],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Responsible AI guard blocked rogue account")
    return True

def enforce_agentic_safeguards(agent_cfg, sqs_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if agent_cfg.get("agent_autonomy") in {"task_based", "fully_autonomous"}:
        if not agent_cfg.get("human_in_the_loop_escape_hatch"):
            raise ValueError("Task-based and autonomous agents require Human-in-the-Loop escape hatch")
    if not agent_cfg.get("multimodal_content_safety") or not agent_cfg.get("rtbf_purge_supported"):
        raise ValueError("Multimodal content safety gateway and RTBF purge support are mandatory")
    sqs = sqs_client or boto3.client("sqs", region_name="us-east-1")
    qname = agent_cfg.get("hitl_queue_name", "waf-responsible-ai-hitl-gate")
    try:
        resp = sqs.create_queue(QueueName=qname)
        return {"hitl_queue_url": resp["QueueUrl"], "safety_gate": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"HITL escape queue creation failed: {exc}") from exc

def cleanup_resources(queue_urls=None, sqs_client=None, sts_client=None):
    verify_account_lock(sts_client)
    sqs = sqs_client or boto3.client("sqs", region_name="us-east-1")
    removed = []
    for qurl in reversed(queue_urls or []):
        try:
            sqs.delete_queue(QueueUrl=qurl)
            removed.append(qurl)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue":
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
