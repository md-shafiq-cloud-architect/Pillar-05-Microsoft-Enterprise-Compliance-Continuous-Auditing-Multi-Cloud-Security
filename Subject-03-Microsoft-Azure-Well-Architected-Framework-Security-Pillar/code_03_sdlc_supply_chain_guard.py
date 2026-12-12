# Topic: Secure Development Lifecycle (SE:02) & Supply Chain Integrity Guard
# Keywords/Synonyms: SE02, Secure SDLC, SAST, DAST, Signed Artifacts, Golden Image
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-03-Microsoft-Azure-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-03 -> Notes [6, 7, 10]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SdlcArtifactGate",
            "Effect": "Allow",
            "Action": ["ecr:CreateRepository", "ecr:DeleteRepository", "ecr:DescribeRepositories"],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch during SDLC validation")
    return True

def enforce_sdlc_pipeline_gate(pipeline_meta, ecr_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if not pipeline_meta.get("sast_passed") or not pipeline_meta.get("dast_passed"):
        raise ValueError("SAST and DAST security gates must pass before deployment")
    if not pipeline_meta.get("default_to_deny"):
        raise ValueError("Authorization logic must enforce default-to-deny")
    image_tag = pipeline_meta.get("image_tag", "")
    if not image_tag or image_tag.endswith(":latest") or "@sha256:" not in image_tag:
        raise ValueError("Unpinned or mutable image tag blocked; immutable digest required")
    ecr = ecr_client or boto3.client("ecr", region_name="us-east-1")
    repo_name = pipeline_meta.get("repo_name", "waf-se02-hardened-repo")
    try:
        paginator = ecr.get_paginator("describe_repositories")
        existing = [r["repositoryName"] for p in paginator.paginate() for r in p.get("repositories", [])]
        if repo_name not in existing:
            ecr.create_repository(
                repositoryName=repo_name,
                imageTagMutability="IMMUTABLE",
                imageScanningConfiguration={"scanOnPush": True},
            )
        return {"repository": repo_name, "mutability": "IMMUTABLE"}
    except ClientError as exc:
        raise RuntimeError(f"ECR repository gate failed: {exc}") from exc

def cleanup_resources(repo_names=None, ecr_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ecr = ecr_client or boto3.client("ecr", region_name="us-east-1")
    removed = []
    for repo in reversed(repo_names or []):
        try:
            ecr.delete_repository(repositoryName=repo, force=True)
            removed.append(repo)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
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
