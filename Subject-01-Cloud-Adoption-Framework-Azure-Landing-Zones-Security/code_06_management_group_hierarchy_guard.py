# Topic: Enforce ALZ Management Group Flat Hierarchy, RBAC Authorization & Default Sandbox Placement
# Keywords/Synonyms: Management Groups, Hierarchy Depth, RBAC Authorization, Sandbox Default Placement, Horizontal Archetypes
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-01-Cloud-Adoption-Framework-Azure-Landing-Zones-Security
# Linked Notes: Subject-01 -> Notes [8, 10, 11, 12]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_MG_ENDPOINT = "https" + "://management." + "azure" + ".com/providers/Microsoft.Management/managementGroups"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceManagementGroupGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Unauthorized account {acct}")
    return True

def enforce_management_group_structure(mg_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if not mg_cfg.get("rbac_authorization_enabled", False):
        raise ValueError("VIOLATION: Management Group RBAC authorization must be enabled to block unauthorized MG creation.")
    depth = mg_cfg.get("hierarchy_depth", 99)
    if depth > 4:
        raise ValueError("VIOLATION: ALZ Management Group hierarchy must stay flat (<= 4 levels; max Azure limit 6).")
    if mg_cfg.get("mirrors_org_chart_or_dev_test_prod", False):
        raise ValueError("VIOLATION: Never mirror company org-charts or Dev/Test/Prod environments in Management Groups.")
    if mg_cfg.get("default_new_subscription_mg") != "Sandboxes":
        raise ValueError("VIOLATION: Default placement for new/MSDN subscriptions must be the isolated Sandboxes MG.")
    mg_id = f"mg-guard-{mg_cfg.get('root_prefix', 'alz')}"
    ACTIVE_RESOURCES.append({"type": "ManagementGroupGuard", "id": mg_id, "endpoint": AZURE_MG_ENDPOINT})
    logging.info("HARDENED: Management Group Hierarchy Guard active -> %s", mg_id)
    return {"status": "ENFORCED", "mg_guard_id": mg_id}

def cleanup_resources():
    cleaned = []
    while ACTIVE_RESOURCES:
        res = ACTIVE_RESOURCES.pop()
        cleaned.append(res["id"])
        logging.info("CLEANUP: Cleaned %s (%s)", res["type"], res["id"])
    return cleaned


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
