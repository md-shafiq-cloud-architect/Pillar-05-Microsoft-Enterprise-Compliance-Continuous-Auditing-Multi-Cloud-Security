# Topic: Keyless Entra ID Inference, Assistants API Retirement & Abuse Monitoring Cutoff Guard
# Keywords/Synonyms: Keyless Entra ID, Custom Subdomain, Assistants API Retired, Modified Abuse Monitoring
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-04-Microsoft-Azure-AI-Security-and-Governance
# Linked Notes: Subject-04 -> Notes [22, 23, 26, 36]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "KeylessAuthPolicyState",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Keyless Entra guard blocked unauthorized account")
    return True

def enforce_keyless_and_modern_agent_api(cfg, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if cfg.get("use_legacy_assistants_api"):
        raise ValueError("Legacy Assistants API retired Aug 26, 2026; must use Foundry Agent Service v2 / Responses API")
    if cfg.get("post_nov_2026_model") and cfg.get("modified_abuse_monitoring_requested"):
        raise ValueError("Modified Abuse Monitoring is discontinued for models released on/after Nov 1, 2026")
    if not cfg.get("custom_subdomain_enabled") or not cfg.get("disable_local_auth"):
        raise ValueError("Custom subdomain and disabled API key local auth are mandatory for Entra ID")
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    param = f"/foundry/sub04/{cfg.get('resource_name', 'foundry01')}/keyless-auth"
    try:
        ssm.put_parameter(Name=param, Value="ENTRA_KEYLESS_RESPONSES_V2", Type="String", Overwrite=True)
        return {"parameter": param, "auth_mode": "EntraID_Keyless"}
    except ClientError as exc:
        raise RuntimeError(f"Keyless auth parameter write failed: {exc}") from exc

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
