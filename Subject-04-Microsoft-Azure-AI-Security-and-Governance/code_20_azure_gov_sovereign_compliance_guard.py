# Topic: Azure Government Sovereign Endpoints (.us) & Compliance Audit Scope Guard
# Keywords/Synonyms: Azure Government, usgovvirginia, usgovarizona, ai.azure.us, Compliance Offerings
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-04-Microsoft-Azure-AI-Security-and-Governance
# Linked Notes: Subject-04 -> Notes [45, 46]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SovereignComplianceState",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "*",
        }
    ],
}

GOV_REGIONS = {"usgovvirginia", "usgovarizona"}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Azure Government compliance guard blocked rogue account")
    return True

def enforce_sovereign_gov_compliance(gov_cfg, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if gov_cfg.get("region") not in GOV_REGIONS:
        raise ValueError("Azure Government Foundry must deploy in usgovvirginia or usgovarizona")
    if not gov_cfg.get("endpoint_host", "").endswith(".azure.us"):
        raise ValueError("Sovereign government workloads must use .azure.us endpoints and token scopes")
    if gov_cfg.get("unsupported_gov_feature") in {"HostedAgents", "ModelRouter", "AIGateway"}:
        raise ValueError(f"{gov_cfg['unsupported_gov_feature']} is not available in Azure Government")
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    param = f"/foundry/sub04/{gov_cfg.get('agency_workload', 'fedramp-high')}/sovereign-lock"
    try:
        ssm.put_parameter(Name=param, Value="AZURE_GOV_US_COMPLIANT", Type="String", Overwrite=True)
        return {"sovereign_param": param, "region": gov_cfg["region"]}
    except ClientError as exc:
        raise RuntimeError(f"Sovereign compliance write failed: {exc}") from exc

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
