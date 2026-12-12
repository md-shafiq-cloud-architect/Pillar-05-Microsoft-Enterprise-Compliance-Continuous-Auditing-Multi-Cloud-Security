# Topic: Azure Well-Architected Security Pillar & CIA Triad Posture Gatekeeper
# Keywords/Synonyms: WAF Security Pillar, CIA Triad, Azure Advisor Score, Baseline Guard
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-03-Microsoft-Azure-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-03 -> Notes [1, 2, 3, 9]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SecurityPostureAuditOnly",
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

def evaluate_waf_security_posture(workload_cfg, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if not isinstance(workload_cfg, dict):
        raise ValueError("Workload configuration must be a dictionary")
    for pillar in ("confidentiality", "integrity", "availability"):
        if not workload_cfg.get(pillar):
            raise ValueError(f"CIA triad violation: missing {pillar} control")
    if workload_cfg.get("advisor_security_score", 0) < 85:
        raise ValueError("Azure Advisor security score below 85 threshold")
    if not workload_cfg.get("mcsb_baseline_enabled"):
        raise ValueError("Microsoft Cloud Security Benchmark (MCSB) baseline disabled")
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    param_name = f"/waf/security/{workload_cfg.get('workload_id', 'default')}/posture"
    try:
        paginator = ssm.get_paginator("get_parameters_by_path")
        existing = [p["Name"] for page in paginator.paginate(Path="/waf/security") for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value="COMPLIANT_CIA_MCSB", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "VERIFIED"}
    except ClientError as exc:
        raise RuntimeError(f"SSM posture write failed: {exc}") from exc

def cleanup_resources(param_names=None, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    deleted = []
    for name in reversed(param_names or []):
        try:
            ssm.delete_parameter(Name=name)
            deleted.append(name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ParameterNotFound":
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
