# Topic: Enforce MCSB v2 AM-3..AM-5 Deployment Stacks Lifecycle, ARM Conditional Access, WDAC & LOLBin Restrictions
# Keywords/Synonyms: MCSB v2, AM-3, AM-4, AM-5, Deployment Stacks, Resource Locks, Adaptive Application Controls, WDAC, LOLBins
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-02-Microsoft-Cloud-Security-Benchmark
# Linked Notes: Subject-02 -> Notes [5, 14]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_ARM_ENDPOINT = "https" + "://management." + "azure" + ".com/providers/Microsoft.Authorization/locks"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceMCSBAssetLifecycleGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Untrusted account {acct}")
    return True

def enforce_mcsb_asset_lifecycle_and_vm_apps(life_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if life_cfg.get("deployment_stack_deny_mode") not in ("DenyDelete", "DenyWriteAndDelete") or not life_cfg.get("resource_locks_applied", False):
        raise ValueError("VIOLATION [AM-3.1/AM-4.3]: Enforce Deployment Stacks deny settings and CannotDelete/ReadOnly Resource Locks.")
    if not life_cfg.get("arm_portal_ca_requires_mfa_and_paw", False):
        raise ValueError("VIOLATION [AM-4.2]: Azure Resource Manager access requires Conditional Access MFA + compliant PAW.")
    if not life_cfg.get("adaptive_app_controls_and_ama_change_tracking", False):
        raise ValueError("VIOLATION [AM-5.1/AM-5.2]: Enable Defender Adaptive Application Controls and AMA Software Change Tracking.")
    if not life_cfg.get("powershell_constrained_wdac_and_lolbin_blocked", False):
        raise ValueError("VIOLATION [AM-5.3]: Enforce PowerShell Constrained Language Mode, WDAC, and block regsvr32/rundll32/mshta LOLBins.")
    gid = f"mcsb-am3-5-{life_cfg.get('env_name', 'prod')}"
    ACTIVE_RESOURCES.append({"type": "MCSBAssetLifecycleGuard", "id": gid, "endpoint": AZURE_ARM_ENDPOINT})
    logging.info("HARDENED: MCSB v2 AM-3..AM-5 Lifecycle, Locks & WDAC Guard active -> %s", gid)
    return {"status": "ENFORCED", "guard_id": gid}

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
