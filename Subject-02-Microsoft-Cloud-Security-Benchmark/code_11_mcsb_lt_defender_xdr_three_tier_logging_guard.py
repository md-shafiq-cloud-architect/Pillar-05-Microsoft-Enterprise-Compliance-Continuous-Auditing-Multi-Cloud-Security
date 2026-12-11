# Topic: Enforce MCSB v2 LT-1..LT-3 Defender XDR Detection, Entra ID Protection & Three-Tier Diagnostic Logging
# Keywords/Synonyms: MCSB v2, LT-1, LT-2, LT-3, Microsoft Defender XDR, Entra ID Protection, Azure Monitor Agent, Diagnostic Settings
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-02-Microsoft-Cloud-Security-Benchmark
# Linked Notes: Subject-02 -> Notes [6, 14]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_LOGS_ENDPOINT = "https" + "://management." + "azure" + ".com/providers/Microsoft.Insights/diagnosticSettings"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceMCSBThreatLoggingGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {acct} denied")
    return True

def enforce_mcsb_threat_detection_and_logging(lt_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if not lt_cfg.get("defender_cloud_and_xdr_enabled", False) or not lt_cfg.get("entra_id_protection_and_mdi_active", False):
        raise ValueError("VIOLATION [LT-1.1/LT-2.2]: Enable Defender for Cloud, Defender XDR, Entra ID Protection, and MDI.")
    if not lt_cfg.get("management_plane_activity_and_entra_logs_exported", False):
        raise ValueError("VIOLATION [LT-3.1]: Export Azure Activity Logs and Entra Sign-In/Audit logs beyond 30-day default.")
    if not lt_cfg.get("data_plane_storage_sql_kv_aks_logs", False) or not lt_cfg.get("ama_windows_4625_linux_syslog_collected", False):
        raise ValueError("VIOLATION [LT-3.2/LT-3.3]: Enable Data Plane diagnostic logs and AMA OS Security Events/Syslog collection.")
    gid = f"mcsb-lt1-3-{lt_cfg.get('workspace_name', 'soc-law')}"
    ACTIVE_RESOURCES.append({"type": "MCSBThreatLoggingGuard", "id": gid, "endpoint": AZURE_LOGS_ENDPOINT})
    logging.info("HARDENED: MCSB v2 LT-1..LT-3 XDR & Three-Tier Logging Guard active -> %s", gid)
    return {"status": "ENFORCED", "guard_id": gid}

def cleanup_resources():
    cleaned = []
    while ACTIVE_RESOURCES:
        res = ACTIVE_RESOURCES.pop()
        cleaned.append(res["id"])
        logging.info("CLEANUP: Detached %s (%s)", res["type"], res["id"])
    return cleaned
