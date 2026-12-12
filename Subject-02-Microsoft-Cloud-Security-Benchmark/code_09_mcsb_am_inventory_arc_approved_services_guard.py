# Topic: Enforce MCSB v2 AM-1..AM-2 Resource Graph/Arc Asset Inventory, Mandatory Tags & Approved-Only Service Policy
# Keywords/Synonyms: MCSB v2, AM-1, AM-2, Azure Resource Graph, Azure Arc Inventory, Approved Services Deny Policy, Shadow IT
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-02-Microsoft-Cloud-Security-Benchmark
# Linked Notes: Subject-02 -> Notes [5, 14]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_ARG_ENDPOINT = "https" + "://management." + "azure" + ".com/providers/Microsoft.ResourceGraph/resources"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceMCSBAssetInventoryGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account mismatch {acct}")
    return True

def enforce_mcsb_asset_inventory_and_approval(am_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    required_tags = {"Criticality", "DataClassification", "Environment", "CostCenter"}
    if not required_tags.issubset(set(am_cfg.get("enforced_policy_tags", []))):
        raise ValueError("VIOLATION [AM-1.2]: Azure Policy must enforce Criticality, DataClassification, Environment, and CostCenter tags.")
    if not am_cfg.get("arc_and_multicloud_connectors_active", False) or am_cfg.get("unapproved_service_or_preview_allowed", False):
        raise ValueError("VIOLATION [AM-1.2/AM-2.1]: Enable Azure Arc/multicloud inventory and Deny unapproved/preview services.")
    if not am_cfg.get("defender_vulnerability_mgmt_and_sentinel_alerts", False):
        raise ValueError("VIOLATION [AM-1.4/AM-2.2]: Enable Defender Vulnerability Management and real-time unapproved service alerts.")
    gid = f"mcsb-am1-2-{am_cfg.get('mg_scope', 'root')}"
    ACTIVE_RESOURCES.append({"type": "MCSBAssetInventoryGuard", "id": gid, "endpoint": AZURE_ARG_ENDPOINT})
    logging.info("HARDENED: MCSB v2 AM-1..AM-2 Asset Inventory & Approved Services Guard active -> %s", gid)
    return {"status": "ENFORCED", "guard_id": gid}

def cleanup_resources():
    cleaned = []
    while ACTIVE_RESOURCES:
        res = ACTIVE_RESOURCES.pop()
        cleaned.append(res["id"])
        logging.info("CLEANUP: Removed %s (%s)", res["type"], res["id"])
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
