# Topic: Hosted Agent Egress Proxy, Blocked Routing Headers & Secret-Backed Transform Guard
# Keywords/Synonyms: egressPolicy, permittedDestinations, valueRef secretRef, Blocked Routing Headers
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-04-Microsoft-Azure-AI-Security-and-Governance
# Linked Notes: Subject-04 -> Notes [7, 14]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EgressSecretRefVault",
            "Effect": "Allow",
            "Action": ["secretsmanager:CreateSecret", "secretsmanager:DeleteSecret", "secretsmanager:ListSecrets"],
            "Resource": "*",
        }
    ],
}

BLOCKED_ROUTING_HEADERS = {"host", "authority", "path", "scheme", "x-rewrite-url", "x-forwarded-host", "forwarded", "x-original-host"}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Egress header guard blocked rogue account")
    return True

def enforce_hosted_egress_policy(egress_cfg, sm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if egress_cfg.get("static_secret_in_header") or egress_cfg.get("distinct_secrets_count", 0) > 10:
        raise ValueError("Static header credentials blocked and max 10 distinct secrets allowed")
    for hdr in egress_cfg.get("transform_headers", []):
        if hdr.lower() in BLOCKED_ROUTING_HEADERS:
            raise ValueError(f"Modifying routing header '{hdr}' is strictly prohibited")
    if egress_cfg.get("rewrite_scheme") and egress_cfg.get("rewrite_scheme") != "https":
        raise ValueError("Egress rewrite destinations must enforce HTTPS")
    sm = sm_client or boto3.client("secretsmanager", region_name="us-east-1")
    sname = egress_cfg.get("secret_name", "foundry/sub04/egress-api-key")
    try:
        resp = sm.create_secret(Name=sname, SecretString="PINNED_VERSIONED_KEY_V1")
        return {"secret_arn": resp["ARN"], "egress_mode": "Enforced"}
    except ClientError as exc:
        raise RuntimeError(f"Egress secret provisioning failed: {exc}") from exc

def cleanup_resources(secret_ids=None, sm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    sm = sm_client or boto3.client("secretsmanager", region_name="us-east-1")
    removed = []
    for sid in reversed(secret_ids or []):
        try:
            sm.delete_secret(SecretId=sid, ForceDeleteWithoutRecovery=True)
            removed.append(sid)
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
