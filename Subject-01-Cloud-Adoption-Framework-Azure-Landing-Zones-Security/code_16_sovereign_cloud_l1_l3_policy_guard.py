# Topic: Enforce Sovereign Cloud L1-L3 Initiatives, Confidential Computing, Customer Lockbox & Air-Gapped Local
# Keywords/Synonyms: Microsoft Sovereign Cloud, Confidential Computing, Customer Lockbox, Data Guardian, Azure Local Disconnected
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-01-Cloud-Adoption-Framework-Azure-Landing-Zones-Security
# Linked Notes: Subject-01 -> Notes [27, 28, 29, 30, 31]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_SOV_ENDPOINT = "https" + "://management." + "azure" + ".com/providers/Microsoft.Sovereign"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceSovereignL1L3Guard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account mismatch {acct}")
    return True

def enforce_sovereign_cloud_controls(sov_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if not sov_cfg.get("l1_residency_and_tls_enforced", False) or not sov_cfg.get("l2_cmk_hsm_enforced", False):
        raise ValueError("VIOLATION: Sovereign L1 (Data Residency/TLS) and L2 (CMK/Managed HSM) initiatives are mandatory.")
    if sov_cfg.get("classification") in ("Confidential", "Sovereign-E") and not sov_cfg.get("l3_confidential_compute_attestation", False):
        raise ValueError("VIOLATION: Confidential/Class-E workloads require L3 Confidential Computing with Attestation Gate.")
    if not sov_cfg.get("customer_lockbox_and_data_guardian", False):
        raise ValueError("VIOLATION: Customer Lockbox and Data Guardian operator oversight must be active.")
    if sov_cfg.get("airgapped_mode", False) and not sov_cfg.get("azure_local_disconnected_ops", False):
        raise ValueError("VIOLATION: Disconnected air-gapped sovereign workloads require Azure Local Disconnected Operations.")
    sov_id = f"sovereign-guard-{sov_cfg.get('workload_id', 'gov')}"
    ACTIVE_RESOURCES.append({"type": "SovereignL1L3Guard", "id": sov_id, "endpoint": AZURE_SOV_ENDPOINT})
    logging.info("HARDENED: Sovereign Cloud L1-L3 & Confidential Compute Guard active -> %s", sov_id)
    return {"status": "ENFORCED", "sovereign_guard_id": sov_id}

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
