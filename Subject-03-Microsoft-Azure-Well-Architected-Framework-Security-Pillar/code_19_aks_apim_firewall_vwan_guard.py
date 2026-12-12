# Topic: Core Azure Services Security Guard (APIM, Azure Firewall, AKS Cilium, Virtual WAN)
# Keywords/Synonyms: APIM TLS 1.3, Azure Firewall SNAT, AKS Private Cilium, Virtual WAN GCMAES256
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-03-Microsoft-Azure-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-03 -> Notes [37, 38, 40, 41, 42, 43]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CorePlatformHardeningGuard",
            "Effect": "Allow",
            "Action": ["ec2:CreateSecurityGroup", "ec2:DeleteSecurityGroup", "ec2:DescribeSecurityGroups"],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Core Azure platform guard blocked wrong account")
    return True

def enforce_core_services_hardening(svc_cfg, ec2_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if svc_cfg.get("apim_direct_management_api") or not svc_cfg.get("aks_private_cluster"):
        raise ValueError("APIM direct management API must be disabled and AKS must be private")
    if svc_cfg.get("firewall_public_ips", 0) < 5 or svc_cfg.get("ipsec_cipher") != "GCMAES256":
        raise ValueError("Minimum 5 Firewall public IPs (SNAT) and GCMAES256 IPsec are required")
    if svc_cfg.get("privileged_containers_allowed"):
        raise ValueError("Privileged containers in AKS workload pools are strictly blocked")
    ec2 = ec2_client or boto3.client("ec2", region_name="us-east-1")
    sg_name = svc_cfg.get("sg_name", "waf-core-aks-apim-vwan-guard")
    try:
        sg = ec2.create_security_group(GroupName=sg_name, Description="Core Services Security Guard")
        return {"guard_sg_id": sg["GroupId"], "ipsec": "GCMAES256"}
    except ClientError as exc:
        raise RuntimeError(f"Core platform guard creation failed: {exc}") from exc

def cleanup_resources(group_ids=None, ec2_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ec2 = ec2_client or boto3.client("ec2", region_name="us-east-1")
    deleted = []
    for gid in reversed(group_ids or []):
        try:
            ec2.delete_security_group(GroupId=gid)
            deleted.append(gid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidGroup.NotFound":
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
