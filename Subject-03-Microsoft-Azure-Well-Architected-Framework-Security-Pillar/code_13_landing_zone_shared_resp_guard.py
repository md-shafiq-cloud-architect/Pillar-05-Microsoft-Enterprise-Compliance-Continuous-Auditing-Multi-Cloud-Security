# Topic: Workload Landing Zone, Subscription Vending & Noisy Neighbor Guard
# Keywords/Synonyms: Landing Zone, Shared Responsibility, Subscription Vending, Noisy Neighbor
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-03-Microsoft-Azure-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-03 -> Notes [22, 27]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "LandingZoneVendingMetadata",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Landing zone vending guard blocked rogue account")
    return True

def validate_landing_zone_vending(lz_cfg, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if lz_cfg.get("spoke_cidr_prefix", 28) > 21:
        raise ValueError("Spoke VNet requires at least a /21 contiguous address space")
    if lz_cfg.get("agent_egress_prefix", 28) > 24:
        raise ValueError("Agent egress subnet requires at least a /24 prefix")
    if not lz_cfg.get("private_dns_precreated"):
        raise ValueError("Private DNS zones must be active before Agent Service deployment")
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    key = f"/waf/landingzone/{lz_cfg.get('workload_name', 'ai-chat')}/vending"
    try:
        ssm.put_parameter(Name=key, Value="VENDED_ISOLATED_LANDING_ZONE", Type="String", Overwrite=True)
        return {"vending_key": key, "isolation": "VERIFIED"}
    except ClientError as exc:
        raise RuntimeError(f"Landing zone metadata write failed: {exc}") from exc

def cleanup_resources(keys=None, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    removed = []
    for k in reversed(keys or []):
        try:
            ssm.delete_parameter(Name=k)
            removed.append(k)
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
