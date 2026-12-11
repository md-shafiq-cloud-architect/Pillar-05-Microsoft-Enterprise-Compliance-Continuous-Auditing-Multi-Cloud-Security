# Topic: Managed Virtual Network Approved Outbound & Network Security Perimeter (NSP) Guard
# Keywords/Synonyms: Managed Virtual Network, AllowOnlyApprovedOutbound, Network Security Perimeter, NSP Enforced
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-04-Microsoft-Azure-AI-Security-and-Governance
# Linked Notes: Subject-04 -> Notes [28, 29]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ManagedVnetNspState",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Managed VNet / NSP guard blocked rogue account")
    return True

def enforce_managed_vnet_and_nsp(cfg, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if cfg.get("managed_outbound_mode") != "AllowOnlyApprovedOutbound":
        raise ValueError("Managed VNet must enforce AllowOnlyApprovedOutbound isolation mode")
    if cfg.get("nsp_access_mode") != "Enforced" or not cfg.get("diagnostic_logs_enabled"):
        raise ValueError("Network Security Perimeter must run in Enforced mode with allLogs enabled")
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    param = f"/foundry/sub04/{cfg.get('perimeter_name', 'prod-nsp')}/enforced"
    try:
        ssm.put_parameter(Name=param, Value="MANAGED_VNET_NSP_ENFORCED", Type="String", Overwrite=True)
        return {"perimeter_param": param, "nsp_mode": "Enforced"}
    except ClientError as exc:
        raise RuntimeError(f"NSP state write failed: {exc}") from exc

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
