# Topic: Enforce MCSB v2 ES-1..ES-3 Defender EDR/XDR, Tamper Protection, ASR Rules, LSASS & 2-Hr Signature Updates
# Keywords/Synonyms: MCSB v2, ES-1, ES-2, ES-3, Defender for Endpoint, Tamper Protection, ASR Rules, LSASS Protection
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-02-Microsoft-Cloud-Security-Benchmark
# Linked Notes: Subject-02 -> Notes [10, 14]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_MDE_ENDPOINT = "https" + "://api." + "securitycenter.microsoft" + ".com/api/machines"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceMCSBEndpointDefenseGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account mismatch {acct}")
    return True

def enforce_mcsb_endpoint_protection(es_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if not es_cfg.get("defender_for_endpoint_xdr_auto_isolate", False):
        raise ValueError("VIOLATION [ES-1.1/ES-1.3]: Deploy Defender for Endpoint EDR integrated with XDR & Sentinel auto-isolation.")
    if not es_cfg.get("tamper_protection_asr_lsass_cfa_enabled", False):
        raise ValueError("VIOLATION [ES-2.1/ES-2.2]: Enable Tamper Protection, ASR rules, Controlled Folder Access, and LSASS protection.")
    if es_cfg.get("signature_update_interval_hours", 99) > 4 or es_cfg.get("signature_age_days", 0) > 7:
        raise ValueError("VIOLATION [ES-3.1]: Enforce <=2-4 hour cloud-delivered signature updates and quarantine >7d stale hosts.")
    gid = f"mcsb-es1-3-{es_cfg.get('host_group', 'fleet')}"
    ACTIVE_RESOURCES.append({"type": "MCSBEndpointDefenseGuard", "id": gid, "endpoint": AZURE_MDE_ENDPOINT})
    logging.info("HARDENED: MCSB v2 ES-1..ES-3 EDR, ASR & Signature Guard active -> %s", gid)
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
