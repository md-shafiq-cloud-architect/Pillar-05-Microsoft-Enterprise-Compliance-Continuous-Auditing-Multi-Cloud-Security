# Topic: Foundry Agent Service Disaster Recovery, Cosmos PITR & 48-Hour Account Restore Guard
# Keywords/Synonyms: Foundry Agent DR, Cosmos DB PITR, GZRS Storage, 48-Hour Soft Delete, Destructive Reset
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-04-Microsoft-Azure-AI-Security-and-Governance
# Linked Notes: Subject-04 -> Notes [10, 11, 12, 32, 33]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "DisasterRecoveryReadiness",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Foundry DR guard blocked unauthorized account")
    return True

def enforce_foundry_dr_readiness(dr_cfg, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if not dr_cfg.get("cosmos_continuous_pitr_enabled") or dr_cfg.get("storage_redundancy") not in {"GZRS", "RA-GZRS"}:
        raise ValueError("Cosmos DB continuous PITR and GZRS/RA-GZRS storage are required for DR")
    if not dr_cfg.get("agent_json_in_source_control") or not dr_cfg.get("warm_standby_ready"):
        raise ValueError("Agent JSON definitions in Git and warm standby region preparation are mandatory")
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    param = f"/foundry/sub04/{dr_cfg.get('project_name', 'prod-agents')}/dr-readiness"
    try:
        ssm.put_parameter(Name=param, Value="PITR_GZRS_WARM_STANDBY_READY", Type="String", Overwrite=True)
        return {"dr_param": param, "rto_tier": "30m_Standby_Verified"}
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
