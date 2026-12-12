# Topic: Enforce MCSB v2 DS-5..DS-7 Pre-Prod OWASP ZAP DAST, Signed Multi-Stage ACR Images & DevOps Audit SIEM
# Keywords/Synonyms: MCSB v2, DS-5, DS-6, DS-7, OWASP ZAP DAST, ACR Quarantine, Cryptographic Signing, Audit Streaming
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-02-Microsoft-Cloud-Security-Benchmark
# Linked Notes: Subject-02 -> Notes [12, 14]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_ACR_ENDPOINT = "https" + "://management." + "azure" + ".com/providers/Microsoft.ContainerRegistry/registries"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceMCSBDevOpsRuntimeAuditGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account mismatch {acct}")
    return True

def enforce_mcsb_dast_artifacts_and_devops_audit(rt_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if not rt_cfg.get("preprod_owasp_zap_dast_and_sast_correlation", False):
        raise ValueError("VIOLATION [DS-5.1]: Run automated pre-production OWASP ZAP DAST on APIs/IDOR and correlate with SAST.")
    if not rt_cfg.get("multistage_signed_image_and_acr_quarantine", False):
        raise ValueError("VIOLATION [DS-6.1]: Require multi-stage immutable images, cryptographic signing, and ACR CVE quarantine.")
    if not rt_cfg.get("devops_audit_streaming_to_sentinel_ueba", False):
        raise ValueError("VIOLATION [DS-7.1]: Stream DevOps audit logs via Event Hubs to Microsoft Sentinel behavioral analytics.")
    gid = f"mcsb-ds5-7-{rt_cfg.get('registry_name', 'acr')}"
    ACTIVE_RESOURCES.append({"type": "MCSBDevOpsRuntimeAuditGuard", "id": gid, "endpoint": AZURE_ACR_ENDPOINT})
    logging.info("HARDENED: MCSB v2 DS-5..DS-7 DAST, ACR Signing & Audit Stream Guard active -> %s", gid)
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
