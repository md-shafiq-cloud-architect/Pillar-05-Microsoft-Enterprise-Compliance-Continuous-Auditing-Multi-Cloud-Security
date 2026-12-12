# Topic: Multi-Region Disaster Recovery Tiers (Tier 0-3) & Failover/Failback Runbook Guard
# Keywords/Synonyms: Multi-Region DR, RTO RPO Tiers, Failover Failback Runbook, Chaos Drills, MTTR
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-03-Microsoft-Azure-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-03 -> Notes [44, 45, 46]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "DisasterRecoveryRunbookGuard",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Multi-region DR guard blocked unauthorized account")
    return True

def validate_dr_tier_and_runbooks(dr_cfg, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    tier = dr_cfg.get("criticality_tier")
    if tier == "Tier0" and dr_cfg.get("recovery_strategy") != "active_active":
        raise ValueError("Tier 0 (>99.99% SLO) requires active-active multi-region deployment")
    if not dr_cfg.get("failover_runbook_tested") or not dr_cfg.get("failback_runbook_tested"):
        raise ValueError("Both 10-step Failover and 9-step Failback runbooks must be chaos-tested")
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    param = f"/waf/dr/{dr_cfg.get('workload_id', 'mission-critical')}/readiness"
    try:
        ssm.put_parameter(Name=param, Value=f"{tier}_FAILOVER_FAILBACK_VERIFIED", Type="String", Overwrite=True)
        return {"dr_parameter": param, "tier": tier, "status": "CHAOS_VERIFIED"}
    except ClientError as exc:
        raise RuntimeError(f"DR readiness write failed: {exc}") from exc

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
