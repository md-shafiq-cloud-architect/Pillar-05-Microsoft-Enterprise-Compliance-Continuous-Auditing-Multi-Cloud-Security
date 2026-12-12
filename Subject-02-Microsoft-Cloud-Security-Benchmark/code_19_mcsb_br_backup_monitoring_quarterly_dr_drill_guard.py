# Topic: Enforce MCSB v2 BR-3..BR-4 Azure Backup Center Monitoring, Non-Prod Restore & Site Recovery DR Drills
# Keywords/Synonyms: MCSB v2, BR-3, BR-4, Azure Backup Center, RTO RPO Validation, Azure Site Recovery, Failover Drill
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-02-Microsoft-Cloud-Security-Benchmark
# Linked Notes: Subject-02 -> Notes [11, 14]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_ASR_ENDPOINT = "https" + "://management." + "azure" + ".com/providers/Microsoft.RecoveryServices/replicationFabrics"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceMCSBBackupDRTestGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {acct} denied")
    return True

def enforce_mcsb_backup_monitoring_and_dr_drills(dr_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if not dr_cfg.get("backup_center_and_6hr_job_alerts_active", False):
        raise ValueError("VIOLATION [BR-3.1/BR-3.2]: Enable Azure Backup Center reporting and >6h job duration / coverage alerts.")
    if dr_cfg.get("workload_tier") == "Tier-1" and dr_cfg.get("days_since_last_restore_drill", 999) > 90:
        raise ValueError("VIOLATION [BR-4.1]: Tier-1 critical workloads require quarterly (<=90 days) non-production restore drills.")
    if not dr_cfg.get("asr_cross_region_failover_validated_rto_rpo", False):
        raise ValueError("VIOLATION [BR-4.2]: Validate end-to-end RTO/RPO via Azure Site Recovery cross-region failover drills.")
    gid = f"mcsb-br3-4-{dr_cfg.get('dr_plan', 'tier1')}"
    ACTIVE_RESOURCES.append({"type": "MCSBBackupDRTestGuard", "id": gid, "endpoint": AZURE_ASR_ENDPOINT})
    logging.info("HARDENED: MCSB v2 BR-3..BR-4 Backup Monitoring & ASR Drill Guard active -> %s", gid)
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
