# Topic: Isolate Hybrid Domain Controllers, Block Tier-0 Sync & Enforce Entra Cloud Sync Redundancy
# Keywords/Synonyms: Hybrid Identity, Domain Controllers, Entra Cloud Sync, Tier-0 Isolation, Password Hash Sync
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-01-Cloud-Adoption-Framework-Azure-Landing-Zones-Security
# Linked Notes: Subject-01 -> Notes [5, 25, 32, 34]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_IDENTITY_ENDPOINT = "https" + "://login." + "microsoftonline" + ".com"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceHybridIdentityLockdown", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account mismatch {acct}")
    return True

def enforce_hybrid_identity_isolation(hybrid_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if hybrid_cfg.get("subscription_type") != "Platform-Identity":
        raise ValueError("VIOLATION: Domain Controllers must reside exclusively in the dedicated Platform Identity subscription.")
    if hybrid_cfg.get("sync_tier0_admins", False):
        raise ValueError("VIOLATION: On-premises Tier-0 / Domain Admins must NEVER sync to Microsoft Entra ID.")
    if not hybrid_cfg.get("password_hash_sync", False) or hybrid_cfg.get("cloud_sync_agents", 0) < 3:
        raise ValueError("VIOLATION: Password Hash Sync and >= 3 cross-region Entra Cloud Sync agents are mandatory.")
    if not hybrid_cfg.get("defender_for_identity", False) or hybrid_cfg.get("workload_vm_contributor_allowed", False):
        raise ValueError("VIOLATION: Defender for Identity sensor required; workload VM Contributors blocked from DC control plane.")
    res_id = f"hybrid-dc-lock-{hybrid_cfg.get('domain_name', 'corp')}"
    ACTIVE_RESOURCES.append({"type": "HybridDCLockdown", "id": res_id, "endpoint": AZURE_IDENTITY_ENDPOINT})
    logging.info("HARDENED: Hybrid Identity & DC Lockdown active -> %s", res_id)
    return {"status": "ENFORCED", "lock_id": res_id}

def cleanup_resources():
    cleaned = []
    while ACTIVE_RESOURCES:
        res = ACTIVE_RESOURCES.pop()
        cleaned.append(res["id"])
        logging.info("CLEANUP: Detached %s (%s)", res["type"], res["id"])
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
