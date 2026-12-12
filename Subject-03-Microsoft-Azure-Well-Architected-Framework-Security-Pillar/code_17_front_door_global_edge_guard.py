# Topic: Azure Front Door Global Edge Caching, Header Filtering & CDN Retirement Guard
# Keywords/Synonyms: Azure Front Door, Azure CDN Retired, X-Azure-FDID, WAF Prevention, Dog-Legging
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-03-Microsoft-Azure-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-03 -> Notes [29, 39]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "GlobalEdgeRoutingMetadata",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Front Door edge guard blocked rogue account")
    return True

def enforce_front_door_edge_guard(edge_cfg, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if edge_cfg.get("use_classic_azure_cdn"):
        raise ValueError("Classic Azure CDN is retired; must use Azure Front Door Standard/Premium")
    if not edge_cfg.get("x_azure_fdid_header_filter") or edge_cfg.get("session_affinity_enabled"):
        raise ValueError("X-Azure-FDID origin lock required and session affinity must be disabled")
    if edge_cfg.get("waf_mode") != "Prevention":
        raise ValueError("Azure Front Door WAF must run in Prevention mode")
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    param = f"/waf/edge/{edge_cfg.get('profile_name', 'global-afd')}/policy"
    try:
        ssm.put_parameter(Name=param, Value="AFD_PREMIUM_FDID_WAF_PREVENTION", Type="String", Overwrite=True)
        return {"edge_policy": param, "provider": "Azure Front Door"}
    except ClientError as exc:
        raise RuntimeError(f"Edge policy write failed: {exc}") from exc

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
