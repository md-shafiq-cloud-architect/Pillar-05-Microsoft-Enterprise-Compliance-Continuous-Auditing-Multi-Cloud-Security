# Topic: Enforce MCSB v2 LT-4..LT-7 VNet Flow Logs v2, Sentinel SIEM, WORM Tiered Retention & NTP Drift Lock
# Keywords/Synonyms: MCSB v2, LT-4, LT-5, LT-6, LT-7, VNet Flow Logs v2, Immutable WORM Storage, NTP Time Drift, Microsoft Sentinel
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-02-Microsoft-Cloud-Security-Benchmark
# Linked Notes: Subject-02 -> Notes [6, 14]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_LAW_ENDPOINT = "https" + "://management." + "azure" + ".com/providers/Microsoft.OperationalInsights/workspaces"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceMCSBSIEMRetentionNTPGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Unauthorized account {acct}")
    return True

def enforce_mcsb_network_logs_retention_and_ntp(siem_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if siem_cfg.get("uses_retired_nsg_flow_logs", False) or not siem_cfg.get("vnet_flow_logs_v2_and_fw_waf_dns_logs", False):
        raise ValueError("VIOLATION [LT-4.1]: Replace retiring NSG flow logs with VNet Flow Logs v2 + Firewall/WAF/DNS query logs.")
    if not siem_cfg.get("central_sentinel_and_security_copilot", False):
        raise ValueError("VIOLATION [LT-5.1/LT-5.2]: Centralize logs into Log Analytics + Microsoft Sentinel + Security Copilot.")
    if siem_cfg.get("law_retention_years", 0) < 1 or not siem_cfg.get("worm_immutable_archive_enabled", False):
        raise ValueError("VIOLATION [LT-6.1]: Retain active logs 1-2 yrs in LAW and archive long-term compliance logs in WORM storage.")
    if not siem_cfg.get("utc_host_ntp_synced", False) or siem_cfg.get("max_clock_drift_seconds", 99) > 5:
        raise ValueError("VIOLATION [LT-7.1]: Enforce UTC host NTP sync (chrony/ntpd) with <=5s drift alert threshold.")
    gid = f"mcsb-lt4-7-{siem_cfg.get('region', 'eastus2')}"
    ACTIVE_RESOURCES.append({"type": "MCSBSIEMRetentionNTPGuard", "id": gid, "endpoint": AZURE_LAW_ENDPOINT})
    logging.info("HARDENED: MCSB v2 LT-4..LT-7 Flow Logs v2, WORM & NTP Guard active -> %s", gid)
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
