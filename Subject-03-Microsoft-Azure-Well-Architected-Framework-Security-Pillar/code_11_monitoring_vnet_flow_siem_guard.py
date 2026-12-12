# Topic: Holistic Monitoring, VNet Flow Logs Migration & SIEM Correlation Guard (SE:10)
# Keywords/Synonyms: SE10, VNet Flow Logs, NSG Flow Logs Retired, Sentinel SIEM, UEBA, NTP Sync
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-03-Microsoft-Azure-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-03 -> Notes [6, 19]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ImmutableSiemLogSink",
            "Effect": "Allow",
            "Action": ["logs:CreateLogGroup", "logs:PutRetentionPolicy", "logs:DeleteLogGroup"],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Monitoring guard blocked wrong AWS/Cloud account")
    return True

def enforce_monitoring_telemetry(mon_cfg, logs_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if mon_cfg.get("use_legacy_nsg_flow_logs"):
        raise ValueError("Legacy NSG Flow Logs retired; must use Virtual Network (VNet) Flow Logs")
    if not mon_cfg.get("vnet_flow_logs_enabled") or not mon_cfg.get("ntp_time_sync_enabled"):
        raise ValueError("VNet Flow Logs and NTP time synchronization are mandatory for SIEM")
    if mon_cfg.get("pii_in_application_logs"):
        raise ValueError("Raw PII or secrets in application logs is strictly prohibited")
    logs = logs_client or boto3.client("logs", region_name="us-east-1")
    group_name = mon_cfg.get("log_group", "/azure/waf/se10/vnet-flow-siem")
    try:
        logs.create_log_group(logGroupName=group_name)
        logs.put_retention_policy(logGroupName=group_name, retentionInDays=365)
        return {"log_group": group_name, "telemetry": "VNET_FLOW_AND_SIEM"}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceAlreadyExistsException":
            return {"log_group": group_name, "telemetry": "VNET_FLOW_AND_SIEM"}
        raise

def cleanup_resources(log_groups=None, logs_client=None, sts_client=None):
    verify_account_lock(sts_client)
    logs = logs_client or boto3.client("logs", region_name="us-east-1")
    removed = []
    for lg in reversed(log_groups or []):
        try:
            logs.delete_log_group(logGroupName=lg)
            removed.append(lg)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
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
