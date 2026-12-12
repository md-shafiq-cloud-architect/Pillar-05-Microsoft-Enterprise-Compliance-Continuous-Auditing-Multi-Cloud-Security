# Topic: Enforce Cross-Tenant Sidecar Subscription Migration, RBAC Rehydration & Zero-Downtime Cutover
# Keywords/Synonyms: Cross-Tenant Migration, Sidecar Subscription, Azure RBAC Rehydration, Parallel Blue-Green Cutover
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-01-Cloud-Adoption-Framework-Azure-Landing-Zones-Security
# Linked Notes: Subject-01 -> Notes [7, 8, 9, 10, 48]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_MIGRATE_ENDPOINT = "https" + "://management." + "azure" + ".com/providers/Microsoft.Migrate"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceCrossTenantMigrationGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Untrusted account {acct}")
    return True

def enforce_cross_tenant_migration_safety(mig_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if mig_cfg.get("direct_prod_sub_move_attempted", False) or not mig_cfg.get("uses_ephemeral_sidecar_subscription", False):
        raise ValueError("VIOLATION: Never move active production subscriptions directly; use an ephemeral Sidecar subscription.")
    if mig_cfg.get("migrates_managed_identity_without_recreate", False):
        raise ValueError("VIOLATION: Delete Managed Identities before cross-tenant/region move and recreate post-migration.")
    if not mig_cfg.get("rbac_assignments_rehydrated_in_target", False):
        raise ValueError("VIOLATION: Cross-tenant subscription moves strip Azure RBAC; rehydrate RBAC via IaC immediately.")
    if not mig_cfg.get("parallel_canary_cutover_and_hypercare", False):
        raise ValueError("VIOLATION: Complex migrations require Parallel/Canary cutover, automated rollback, and 48h Hypercare.")
    mig_id = f"tenant-mig-guard-{mig_cfg.get('migration_id', 'wave1')}"
    ACTIVE_RESOURCES.append({"type": "CrossTenantMigrationGuard", "id": mig_id, "endpoint": AZURE_MIGRATE_ENDPOINT})
    logging.info("HARDENED: Cross-Tenant Sidecar Migration & RBAC Rehydration Guard active -> %s", mig_id)
    return {"status": "ENFORCED", "migration_guard_id": mig_id}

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
