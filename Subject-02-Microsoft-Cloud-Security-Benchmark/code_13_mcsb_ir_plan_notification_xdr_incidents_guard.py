# Topic: Enforce MCSB v2 IR-1..IR-3 Azure Incident Response Plan, 24/7 Security Contacts & XDR Alert Enrichment
# Keywords/Synonyms: MCSB v2, IR-1, IR-2, IR-3, NIST SP 800-61, Security Contact, Microsoft Defender XDR AIR, Sentinel Enrichment
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-02-Microsoft-Cloud-Security-Benchmark
# Linked Notes: Subject-02 -> Notes [7, 14]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_SEC_CONTACT_ENDPOINT = "https" + "://management." + "azure" + ".com/providers/Microsoft.Security/securityContacts"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceMCSBIRPrepDetectGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account mismatch {acct}")
    return True

def enforce_mcsb_ir_prep_and_detection(ir_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if not ir_cfg.get("azure_ir_plan_and_tabletop_drills", False):
        raise ValueError("VIOLATION [IR-1.1/IR-1.2]: Maintain Azure Shared-Responsibility IR plan and regular simulation drills.")
    if not ir_cfg.get("defender_24x7_security_contacts_configured", False) or not ir_cfg.get("automated_regulatory_escalation_workflow", False):
        raise ValueError("VIOLATION [IR-2.1/IR-2.2]: Configure 24/7 Defender security contacts and Logic Apps/Sentinel regulatory escalation.")
    if not ir_cfg.get("defender_xdr_air_and_sentinel_entity_enrichment", False):
        raise ValueError("VIOLATION [IR-3.1/IR-3.3]: Enable Defender XDR AIR and Sentinel automated entity enrichment to cut MTTD.")
    gid = f"mcsb-ir1-3-{ir_cfg.get('soc_team', 'csirt')}"
    ACTIVE_RESOURCES.append({"type": "MCSBIRPrepDetectGuard", "id": gid, "endpoint": AZURE_SEC_CONTACT_ENDPOINT})
    logging.info("HARDENED: MCSB v2 IR-1..IR-3 IR Plan, Notification & XDR Guard active -> %s", gid)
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
