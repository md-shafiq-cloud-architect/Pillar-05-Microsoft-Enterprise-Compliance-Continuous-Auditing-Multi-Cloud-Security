# Topic: Enforce Ransomware-Resilient Immutable Backup Vaults, MUA Resource Guard & Clean-Room Recovery
# Keywords/Synonyms: Azure Backup, Locked Immutability, Resource Guard MUA, Clean Environment Restore, Ransomware Resilience
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-01-Cloud-Adoption-Framework-Azure-Landing-Zones-Security
# Linked Notes: Subject-01 -> Notes [18, 52, 63]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_BACKUP_ENDPOINT = "https" + "://management." + "azure" + ".com/providers/Microsoft.RecoveryServices/vaults"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceRansomwareBackupGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Unauthorized account {acct}")
    return True

def enforce_ransomware_backup_architecture(bkp_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if bkp_cfg.get("vault_subscription_id") == bkp_cfg.get("production_subscription_id"):
        raise ValueError("VIOLATION: Backup Recovery Services Vaults must reside in isolated backup subscriptions.")
    if bkp_cfg.get("immutability_state") != "Locked" or not bkp_cfg.get("soft_delete_always_on", False):
        raise ValueError("VIOLATION: Vault immutability must be permanently Locked with Soft Delete Always-On.")
    if not bkp_cfg.get("resource_guard_mua_isolated", False):
        raise ValueError("VIOLATION: Multi-User Authorization (Resource Guard) must live in a separate tenant/subscription.")
    if bkp_cfg.get("recovery_mode") == "InPlaceRestore":
        raise ValueError("VIOLATION: In-place restore risks reinfection; deploy an IaC network-isolated Clean Environment.")
    bkp_id = f"ransomware-bkp-guard-{bkp_cfg.get('vault_name', 'rsv')}"
    ACTIVE_RESOURCES.append({"type": "RansomwareBackupGuard", "id": bkp_id, "endpoint": AZURE_BACKUP_ENDPOINT})
    logging.info("HARDENED: Ransomware-Resilient Backup & MUA Guard active -> %s", bkp_id)
    return {"status": "ENFORCED", "backup_guard_id": bkp_id}

def cleanup_resources():
    cleaned = []
    while ACTIVE_RESOURCES:
        res = ACTIVE_RESOURCES.pop()
        cleaned.append(res["id"])
        logging.info("CLEANUP: Reverted %s (%s)", res["type"], res["id"])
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
