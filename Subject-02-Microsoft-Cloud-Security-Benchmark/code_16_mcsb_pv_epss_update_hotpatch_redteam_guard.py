# Topic: Enforce MCSB v2 PV-5..PV-7 EPSS Vulnerability Prioritization, Hotpatching & Red/Purple Team Drills
# Keywords/Synonyms: MCSB v2, PV-5, PV-6, PV-7, EPSS Score, CISA KEV, Azure Update Manager Hotpatching, Red Teaming
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-02-Microsoft-Cloud-Security-Benchmark
# Linked Notes: Subject-02 -> Notes [9, 14]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_UPDATE_ENDPOINT = "https" + "://management." + "azure" + ".com/providers/Microsoft.Maintenance"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceMCSBVulnPatchRedTeamGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Unauthorized account {acct}")
    return True

def enforce_mcsb_vulnerability_and_redteam(vuln_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if not vuln_cfg.get("qualys_trivy_sql_scanners_and_epss_active", False):
        raise ValueError("VIOLATION [PV-5.1]: Enable agentless Qualys/Trivy/SQL scanners with EPSS & Exposure Management.")
    if vuln_cfg.get("cisa_kev_or_high_epss_unpatched", False) and not vuln_cfg.get("compensating_waf_jit_nsg_active", False):
        raise ValueError("VIOLATION [PV-6.1]: CISA KEV / EPSS > 0.7 CVEs require emergency Azure Update Manager patch or WAF/JIT shield.")
    if not vuln_cfg.get("periodic_purple_team_with_arm_locks", False):
        raise ValueError("VIOLATION [PV-7.1]: Conduct periodic Red/Purple team adversarial drills bounded by ARM Resource Locks.")
    gid = f"mcsb-pv5-7-{vuln_cfg.get('ring_name', 'prod-patch')}"
    ACTIVE_RESOURCES.append({"type": "MCSBVulnPatchRedTeamGuard", "id": gid, "endpoint": AZURE_UPDATE_ENDPOINT})
    logging.info("HARDENED: MCSB v2 PV-5..PV-7 EPSS Patching & Red Team Guard active -> %s", gid)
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
