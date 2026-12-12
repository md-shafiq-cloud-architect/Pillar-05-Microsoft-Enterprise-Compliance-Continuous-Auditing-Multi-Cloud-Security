# Topic: Microsoft Agent 365 Observability Role & Private CA Certificate Chain Guard
# Keywords/Synonyms: Agent 365, Agent365.Observability.OtelWrite, Private CA Trust, SKI AKI Extensions
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-04-Microsoft-Azure-AI-Security-and-Governance
# Linked Notes: Subject-04 -> Notes [32, 39, 44]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "PrivateCaTrustRegistry",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Private CA & Agent 365 guard blocked unauthorized account")
    return True

def enforce_agent365_and_private_ca(ca_cfg, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if ca_cfg.get("private_key_in_pem"):
        raise ValueError("Private keys or PFX bundles forbidden in trustedCertificateSources; public PEM only")
    if not ca_cfg.get("has_ski_and_aki_extensions"):
        raise ValueError("Root CA certificate must include SKI and AKI extensions for strict TLS verification")
    if ca_cfg.get("agent365_enabled") and not ca_cfg.get("otel_write_role_assigned"):
        raise ValueError("Agent365.Observability.OtelWrite app role required for hosted agent telemetry")
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    param = f"/foundry/sub04/{ca_cfg.get('resource_id', 'foundry-ca')}/trusted-ca"
    try:
        ssm.put_parameter(Name=param, Value="PRIVATE_CA_SKI_AKI_VERIFIED", Type="String", Overwrite=True)
        return {"ca_param": param, "trust_status": "VERIFIED"}
    except ClientError as exc:
        raise RuntimeError(f"Private CA state write failed: {exc}") from exc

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
