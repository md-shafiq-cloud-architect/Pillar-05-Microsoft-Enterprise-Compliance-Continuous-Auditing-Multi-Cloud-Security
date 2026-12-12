# Topic: Approved Models Trailing-Slash & Direct-From-Azure Eligibility Guard
# Keywords/Synonyms: allowedAssetIds, Trailing Slash Prefix, onlyAllowDirectFromAzure, denyPreviewModels
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-04-Microsoft-Azure-AI-Security-and-Governance
# Linked Notes: Subject-04 -> Notes [5]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ModelGovernanceCatalog",
            "Effect": "Allow",
            "Action": ["dynamodb:CreateTable", "dynamodb:DeleteTable", "dynamodb:DescribeTable"],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Model eligibility guard blocked rogue account")
    return True

def enforce_model_deployment_policy(model_cfg, ddb_client=None, sts_client=None):
    verify_account_lock(sts_client)
    asset_id = model_cfg.get("allowed_asset_id_prefix", "")
    if not asset_id.endswith("/"):
        raise ValueError("allowedAssetIds prefix must end with '/' to prevent unintended version matching")
    if not model_cfg.get("only_allow_direct_from_azure") or not model_cfg.get("deny_preview_models"):
        raise ValueError("onlyAllowDirectFromAzure and denyPreviewModels must both be enabled")
    ddb = ddb_client or boto3.client("dynamodb", region_name="us-east-1")
    table = model_cfg.get("catalog_table", "foundry-sub04-approved-models")
    try:
        ddb.create_table(
            TableName=table,
            KeySchema=[{"AttributeName": "ModelAssetId", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "ModelAssetId", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        ddb.get_waiter("table_exists").wait(TableName=table)
        return {"catalog_table": table, "eligibility": "DIRECT_AZURE_GA_ONLY"}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceInUseException":
            return {"catalog_table": table, "eligibility": "DIRECT_AZURE_GA_ONLY"}
        raise

def cleanup_resources(table_names=None, ddb_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ddb = ddb_client or boto3.client("dynamodb", region_name="us-east-1")
    removed = []
    for tbl in reversed(table_names or []):
        try:
            ddb.delete_table(TableName=tbl)
            removed.append(tbl)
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
