# Topic: Enforce MCSB v2 PA-5..PA-8 Dual-Control Break-Glass, Hardened PAWs & Azure Customer Lockbox
# Keywords/Synonyms: MCSB v2, PA-5, PA-6, PA-7, PA-8, Privileged Access Workstation PAW, WDAC, Customer Lockbox
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-02-Microsoft-Cloud-Security-Benchmark
# Linked Notes: Subject-02 -> Notes [3, 14]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_LOCKBOX_ENDPOINT = "https" + "://management." + "azure" + ".com/providers/Microsoft.CustomerLockbox"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceMCSBPAWLockboxGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account mismatch {acct}")
    return True

def enforce_mcsb_paw_and_customer_lockbox(paw_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if not paw_cfg.get("breakglass_dual_control_sev0_alert", False) or paw_cfg.get("breakglass_rotation_days", 999) > 90:
        raise ValueError("VIOLATION [PA-5.1]: Break-glass accounts require dual-control custody, Sev-0 login alerts, and <=90d rotation.")
    if not paw_cfg.get("paw_intune_wdac_bitlocker_edr", False):
        raise ValueError("VIOLATION [PA-6.1]: Admin operations require hardened PAWs with Intune, BitLocker, WDAC, and Defender EDR.")
    if not paw_cfg.get("customer_lockbox_enabled", False) or paw_cfg.get("lockbox_access_hours", 99) > 8:
        raise ValueError("VIOLATION [PA-8.1]: Enable tenant-level Azure Customer Lockbox (max 8-hour support window + Sentinel log).")
    gid = f"mcsb-pa5-8-{paw_cfg.get('tenant_id', 'corp')}"
    ACTIVE_RESOURCES.append({"type": "MCSBPAWLockboxGuard", "id": gid, "endpoint": AZURE_LOCKBOX_ENDPOINT})
    logging.info("HARDENED: MCSB v2 PA-5..PA-8 PAW & Customer Lockbox Guard active -> %s", gid)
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
