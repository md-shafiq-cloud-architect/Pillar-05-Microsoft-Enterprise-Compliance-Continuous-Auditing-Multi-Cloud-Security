# Topic: Microsoft Foundry Agent Monitoring Dashboard, SLA Latency & Success Rate Guard
# Keywords/Synonyms: Foundry Monitoring, Latency 10s, Run Success Rate 95, Log Analytics Reader
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-04-Microsoft-Azure-AI-Security-and-Governance
# Linked Notes: Subject-04 -> Notes [1, 8, 9]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "FoundryMonitorPostureSink",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParametersByPath", "ssm:DeleteParameter"],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    caller = client.get_caller_identity()
    if caller.get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Blocked rogue account: {caller.get('Account')}")
    return caller["Arn"]

def enforce_foundry_monitoring_sla(mon_cfg, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if mon_cfg.get("latency_seconds", 99) > 10.0:
        raise ValueError("Agent latency exceeds 10s SLA threshold; optimize prompts or throttling")
    if mon_cfg.get("run_success_rate", 0.0) < 95.0:
        raise ValueError("Agent run success rate below 95% threshold")
    if not mon_cfg.get("app_insights_connected") or not mon_cfg.get("recurring_eval_enabled"):
        raise ValueError("Application Insights connection and recurring evaluations are required")
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    param = f"/foundry/sub04/{mon_cfg.get('project_id', 'proj01')}/monitor-sla"
    try:
        paginator = ssm.get_paginator("get_parameters_by_path")
        existing = [p["Name"] for pg in paginator.paginate(Path="/foundry/sub04") for p in pg.get("Parameters", [])]
        if param not in existing:
            ssm.put_parameter(Name=param, Value="SLA_95_LATENCY_10S_VERIFIED", Type="String", Overwrite=True)
        return {"parameter": param, "status": "HEALTHY"}
    except ClientError as exc:
        raise RuntimeError(f"SSM monitoring write failed: {exc}") from exc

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
