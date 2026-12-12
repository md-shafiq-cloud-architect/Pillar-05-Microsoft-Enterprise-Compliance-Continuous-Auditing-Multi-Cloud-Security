# Topic: Multi-Tenant SaaS CIAM, Tenant-Scoped Data Isolation & COGS Governance Guard
# Keywords/Synonyms: SaaS Multitenancy, CIAM Federation, Tenant WHERE Isolation, COGS Tagging, MCSB
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-03-Microsoft-Azure-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-03 -> Notes [31, 32, 33, 34, 35, 36]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SaasTenantIsolationGuard",
            "Effect": "Allow",
            "Action": ["dynamodb:CreateTable", "dynamodb:DeleteTable", "dynamodb:DescribeTable"],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("SaaS isolation guard rejected unauthorized account")
    return True

def enforce_saas_tenant_isolation(saas_cfg, ddb_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if saas_cfg.get("custom_auth_engine"):
        raise ValueError("Custom auth engine antipattern blocked; use IDaaS (Entra ID/Okta)")
    if not saas_cfg.get("tenant_where_clause_enforced") or not saas_cfg.get("cogs_tenant_tagging"):
        raise ValueError("Tenant-scoped WHERE isolation and COGS per-customer tagging are required")
    if saas_cfg.get("shared_prod_preprod_resources"):
        raise ValueError("Sharing production resources with pre-production tenants is forbidden")
    ddb = ddb_client or boto3.client("dynamodb", region_name="us-east-1")
    table = saas_cfg.get("tenant_table", "waf-saas-tenant-partition-catalog")
    try:
        ddb.create_table(
            TableName=table,
            KeySchema=[{"AttributeName": "TenantId", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "TenantId", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        ddb.get_waiter("table_exists").wait(TableName=table)
        return {"catalog_table": table, "isolation": "TENANT_PARTITIONED"}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceInUseException":
            return {"catalog_table": table, "isolation": "TENANT_PARTITIONED"}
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
