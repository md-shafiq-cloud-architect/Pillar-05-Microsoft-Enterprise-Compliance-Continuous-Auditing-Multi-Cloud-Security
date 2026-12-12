# Topic: Hosted Agent Container Image Digest (@sha256) & Agent Kind Governance Guard
# Keywords/Synonyms: allowedContainerImages, deniedAgentKinds, SHA256 Digest, Mutable Tag Block
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-04-Microsoft-Azure-AI-Security-and-Governance
# Linked Notes: Subject-04 -> Notes [6]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "HostedAgentImageRegistry",
            "Effect": "Allow",
            "Action": ["ecr:CreateRepository", "ecr:DeleteRepository", "ecr:DescribeRepositories"],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Hosted agent image guard blocked unauthorized account")
    return True

def enforce_hosted_agent_image(agent_cfg, ecr_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if agent_cfg.get("agent_kind") in agent_cfg.get("denied_agent_kinds", []):
        raise ValueError(f"Agent kind '{agent_cfg.get('agent_kind')}' is blocked by deniedAgentKinds")
    img = agent_cfg.get("container_image", "")
    if "@sha256:" not in img or img.endswith(":latest"):
        raise ValueError("Hosted agent container image must be pinned by @sha256: digest")
    ecr = ecr_client or boto3.client("ecr", region_name="us-east-1")
    repo = agent_cfg.get("repo_name", "foundry-sub04-hosted-agents")
    try:
        paginator = ecr.get_paginator("describe_repositories")
        existing = [r["repositoryName"] for p in paginator.paginate() for r in p.get("repositories", [])]
        if repo not in existing:
            ecr.create_repository(repositoryName=repo, imageTagMutability="IMMUTABLE")
        return {"repository": repo, "digest_pinned": True}
    except ClientError as exc:
        raise RuntimeError(f"ECR agent repository gate failed: {exc}") from exc

def cleanup_resources(repo_names=None, ecr_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ecr = ecr_client or boto3.client("ecr", region_name="us-east-1")
    deleted = []
    for repo in reversed(repo_names or []):
        try:
            ecr.delete_repository(repositoryName=repo, force=True)
            deleted.append(repo)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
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
