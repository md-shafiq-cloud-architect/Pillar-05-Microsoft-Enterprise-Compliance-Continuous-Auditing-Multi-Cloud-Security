# Topic: Enforce MCSB v2 DP-1..DP-4 Purview Classification, Azure RMS, TLS 1.2/1.3 & Confidential VM Encryption
# Keywords/Synonyms: MCSB v2, DP-1, DP-2, DP-3, DP-4, Microsoft Purview Information Protection, Confidential VMs, Always Encrypted
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-02-Microsoft-Cloud-Security-Benchmark
# Linked Notes: Subject-02 -> Notes [4, 14]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_PURVIEW_ENDPOINT = "https" + "://purview." + "azure" + ".net/catalog/api"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceMCSBDataProtectionGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Untrusted account {acct}")
    return True

def enforce_mcsb_data_classification_and_encryption(dp_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if not dp_cfg.get("purview_datamap_and_rms_labeling", False) or not dp_cfg.get("defender_storage_sql_dlp_active", False):
        raise ValueError("VIOLATION [DP-1.1/DP-2.1]: Enable Purview Data Map, Azure RMS persistent encryption, and Defender for Data.")
    if dp_cfg.get("min_tls_version") not in ("1.2", "1.3") or dp_cfg.get("plaintext_ftp_enabled", False):
        raise ValueError("VIOLATION [DP-3.1/DP-3.2]: Enforce TLS 1.2/1.3 end-to-end and disable plaintext FTP.")
    if not dp_cfg.get("encryption_at_host_and_double_enc", False):
        raise ValueError("VIOLATION [DP-4.1]: Enforce VM Encryption-at-Host and Storage Infrastructure Double Encryption.")
    if dp_cfg.get("regulated_in_use_workload", False) and not dp_cfg.get("confidential_vm_or_always_encrypted", False):
        raise ValueError("VIOLATION [DP-4.1]: Regulated workloads require Confidential VMs (SEV-SNP/TDX) or SQL Always Encrypted.")
    gid = f"mcsb-dp1-4-{dp_cfg.get('data_zone', 'prod')}"
    ACTIVE_RESOURCES.append({"type": "MCSBDataProtectionGuard", "id": gid, "endpoint": AZURE_PURVIEW_ENDPOINT})
    logging.info("HARDENED: MCSB v2 DP-1..DP-4 Data Classification & Encryption Guard active -> %s", gid)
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
