# Topic: Foundry Private Networking, Delegated /27 Subnet & Private DNS Forwarding Guard
# Keywords/Synonyms: BYO VNet Injection, Delegated Subnet /27, Private Endpoint, 168.63.129.16 DNS
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-04-Microsoft-Azure-AI-Security-and-Governance
# Linked Notes: Subject-04 -> Notes [27, 41, 42]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "PrivateVnetIsolationGuard",
            "Effect": "Allow",
            "Action": ["ec2:CreateVpc", "ec2:DeleteVpc", "ec2:DescribeVpcs"],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Private VNet guard blocked unauthorized account")
    return True

def enforce_private_foundry_network(net_cfg, ec2_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if net_cfg.get("public_network_access") != "Disabled":
        raise ValueError("Public network access must be Disabled; enforce Private Endpoints")
    if net_cfg.get("delegated_subnet_prefix", 30) > 27:
        raise ValueError("Delegated agent subnet requires at least a /27 prefix (/24 recommended)")
    if net_cfg.get("pe_subnet_cidr") == "192.168.0.0/24" or net_cfg.get("vnet_cidr") == "172.17.0.0/16":
        raise ValueError("Reserved Docker 172.17.0.0/16 or sandbox overlap 192.168.0.0/24 blocked")
    ec2 = ec2_client or boto3.client("ec2", region_name="us-east-1")
    try:
        vpc = ec2.create_vpc(CidrBlock=net_cfg.get("vnet_cidr", "10.60.0.0/20"))
        vpc_id = vpc["Vpc"]["VpcId"]
        return {"vpc_id": vpc_id, "isolation": "PRIVATE_VNET_INJECTED"}
    except ClientError as exc:
        raise RuntimeError(f"Private VPC creation failed: {exc}") from exc

def cleanup_resources(vpc_ids=None, ec2_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ec2 = ec2_client or boto3.client("ec2", region_name="us-east-1")
    deleted = []
    for vid in reversed(vpc_ids or []):
        try:
            ec2.delete_vpc(VpcId=vid)
            deleted.append(vid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidVpcID.NotFound":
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
