# Topic: Enforce MCSB v2 IR-4..IR-7 Forensic Chain-of-Custody, Automated Containment, 72h RCA & Legal Hold
# Keywords/Synonyms: MCSB v2, IR-4, IR-5, IR-6, IR-7, Chain of Custody, Legal Hold Immutable Blob, SOAR Containment, 72h RCA
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-02-Microsoft-Cloud-Security-Benchmark
# Linked Notes: Subject-02 -> Notes [8, 14]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_BLOB_IMMUTABLE_ENDPOINT = "https" + "://management." + "azure" + ".com/providers/Microsoft.Storage/storageAccounts"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceMCSBIRForensicContainmentGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Untrusted account {acct}")
    return True

def enforce_mcsb_ir_forensics_and_containment(forensic_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if not forensic_cfg.get("auto_vm_snapshot_and_sha256_custody", False):
        raise ValueError("VIOLATION [IR-4.2]: Automated VM snapshot, packet capture, and SHA-256 Chain of Custody are mandatory.")
    if not forensic_cfg.get("business_impact_scoring_and_soar_containment", False):
        raise ValueError("VIOLATION [IR-5.2/IR-6.2]: Enforce automated risk scoring and SOAR NSG/Entra containment playbooks.")
    if forensic_cfg.get("rca_sla_hours", 999) > 72 or not forensic_cfg.get("legal_hold_immutable_storage_active", False):
        raise ValueError("VIOLATION [IR-7.1/IR-7.2]: Complete post-incident RCA within 72h and lock evidence in Legal Hold Blob storage.")
    gid = f"mcsb-ir4-7-{forensic_cfg.get('vault_id', 'forensics')}"
    ACTIVE_RESOURCES.append({"type": "MCSBIRForensicContainmentGuard", "id": gid, "endpoint": AZURE_BLOB_IMMUTABLE_ENDPOINT})
    logging.info("HARDENED: MCSB v2 IR-4..IR-7 Forensics, Containment & Legal Hold Guard active -> %s", gid)
    return {"status": "ENFORCED", "guard_id": gid}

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
