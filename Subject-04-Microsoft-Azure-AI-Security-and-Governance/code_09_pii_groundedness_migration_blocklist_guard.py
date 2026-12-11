# Topic: PII Filter, Text Blocklists & Retiring Groundedness Filter Migration Guard
# Keywords/Synonyms: PII Annotate and Block, Text Blocklist Regex, Groundedness Filter Retirement
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-04-Microsoft-Azure-AI-Security-and-Governance
# Linked Notes: Subject-04 -> Notes [16, 19]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "PiiAndBlocklistState",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("PII and blocklist guard blocked rogue account")
    return True

def enforce_pii_and_groundedness_migration(cfg, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if cfg.get("use_retiring_groundedness_filter"):
        raise ValueError("Groundedness detection filter retires April 30, 2027; migrate to Foundry Evaluation Tooling")
    if cfg.get("pii_filter_mode") != "AnnotateAndBlock":
        raise ValueError("PII filter must be configured in AnnotateAndBlock mode for sensitive workloads")
    if not cfg.get("halt_on_blocklist_hit"):
        raise ValueError("haltOnBlocklistHit must be True to stop execution immediately on restricted terms")
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    param = f"/foundry/sub04/{cfg.get('policy_id', 'pii-blocklist')}/compliance"
    try:
        ssm.put_parameter(Name=param, Value="PII_BLOCK_AND_EVAL_MIGRATED", Type="String", Overwrite=True)
        return {"compliance_param": param, "groundedness_engine": "FoundryEvaluationTooling"}
    except ClientError as exc:
        raise RuntimeError(f"PII/blocklist write failed: {exc}") from exc

def cleanup_resources(param_names=None, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    removed = []
    for name in reversed(param_names or []):
        try:
            ssm.delete_parameter(Name=name)
            removed.append(name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ParameterNotFound":
                raise
    return removed
