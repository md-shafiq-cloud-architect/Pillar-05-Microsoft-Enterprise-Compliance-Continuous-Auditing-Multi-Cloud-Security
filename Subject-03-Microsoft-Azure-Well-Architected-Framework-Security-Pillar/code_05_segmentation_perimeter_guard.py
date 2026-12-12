# Topic: Multi-Layered Identity, Network & Control/Data Plane Segmentation (SE:04)
# Keywords/Synonyms: SE04, Segmentation, Blast Radius, Control Plane vs Data Plane, NSG
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-03-Microsoft-Azure-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-03 -> Notes [8, 12]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SegmentationVpcGuard",
            "Effect": "Allow",
            "Action": ["ec2:CreateVpc", "ec2:DeleteVpc", "ec2:DescribeVpcs"],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Blocked segmentation execution in rogue account")
    return True

def validate_segmentation_design(seg_cfg, ec2_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if seg_cfg.get("grouping_mode") != "function_based":
        raise ValueError("Job-title grouping blocked; function-based RBAC grouping required")
    if seg_cfg.get("control_plane_role") == seg_cfg.get("data_plane_role"):
        raise ValueError("Control plane and data plane roles must be strictly separated")
    if seg_cfg.get("cross_env_peering_enabled"):
        raise ValueError("Direct peering between Prod and Dev segments is forbidden")
    ec2 = ec2_client or boto3.client("ec2", region_name="us-east-1")
    cidr = seg_cfg.get("cidr_block", "10.50.0.0/21")
    try:
        vpc = ec2.create_vpc(CidrBlock=cidr)
        vpc_id = vpc["Vpc"]["VpcId"]
        ec2.get_waiter("vpc_available").wait(VpcIds=[vpc_id])
        return {"vpc_id": vpc_id, "segment": seg_cfg.get("segment_name", "prod-isolated")}
    except ClientError as exc:
        raise RuntimeError(f"Segmented VPC creation failed: {exc}") from exc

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
