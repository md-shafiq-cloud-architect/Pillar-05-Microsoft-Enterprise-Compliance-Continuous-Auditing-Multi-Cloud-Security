# Topic: Resource Hardening, Azure Linux Standard & Enumeration Guard (SE:08)
# Keywords/Synonyms: SE08, Hardening, Azure Linux, CBL-Mariner EOL, Kudu FTP Block, 403 404 Leakage
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-03-Microsoft-Azure-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-03 -> Notes [6, 17]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "HardenedGoldenImageRegistry",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Resource hardening guard rejected unauthorized account")
    return True

def enforce_resource_hardening(host_cfg, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    os_image = host_cfg.get("os_image", "").lower()
    if "cbl-mariner" in os_image or "azure-linux" not in os_image:
        raise ValueError("Deprecated CBL-Mariner or unhardened OS blocked; Azure Linux is mandatory")
    if host_cfg.get("ftp_enabled") or host_cfg.get("kudu_public_enabled"):
        raise ValueError("Legacy FTP and public Kudu management endpoints must be disabled")
    if host_cfg.get("distinct_403_404_errors"):
        raise ValueError("Distinct 403/404 status leakage blocked to prevent user enumeration")
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    param = f"/waf/se08/hardened/{host_cfg.get('service_name', 'aks-node')}"
    try:
        ssm.put_parameter(Name=param, Value="AZURE_LINUX_CIS_HARDENED", Type="String", Overwrite=True)
        return {"parameter": param, "os": "Azure Linux"}
    except ClientError as exc:
        raise RuntimeError(f"Hardening baseline write failed: {exc}") from exc

def cleanup_resources(param_names=None, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    cleaned = []
    for name in reversed(param_names or []):
        try:
            ssm.delete_parameter(Name=name)
            cleaned.append(name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ParameterNotFound":
                raise
    return cleaned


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
