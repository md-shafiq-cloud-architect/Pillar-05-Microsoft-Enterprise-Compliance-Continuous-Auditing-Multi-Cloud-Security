# Topic: Enforce MCSB v2 DP-5..DP-8 CMK/BYOK, FIPS 140-3 Managed HSM, SAN Auto-Renew & Soft-Delete/Purge Lock
# Keywords/Synonyms: MCSB v2, DP-5, DP-6, DP-7, DP-8, Managed HSM, BYOK, SAN Certificates, Purge Protection, Crypto Separation
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-02-Microsoft-Cloud-Security-Benchmark
# Linked Notes: Subject-02 -> Notes [4, 14]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_KV_ENDPOINT = "https" + "://vault." + "azure" + ".net"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceMCSBKeyVaultCertGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Unauthorized account {acct}")
    return True

def enforce_mcsb_keys_and_certificates(kv_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if not kv_cfg.get("cmk_kek_dek_rotation_90d", False) or not kv_cfg.get("crypto_officer_user_separated", False):
        raise ValueError("VIOLATION [DP-5.1/DP-6.3]: Enforce CMK KEK/DEK 90-day rotation and Crypto Officer/User separation.")
    if kv_cfg.get("uses_wildcard_cert", False) or kv_cfg.get("cert_validity_days", 999) > 397 or not kv_cfg.get("cert_auto_renew_80pct", False):
        raise ValueError("VIOLATION [DP-7.1/DP-7.2]: Block wildcard certs; enforce SAN certs (<=397d) with 80% auto-renewal.")
    if not kv_cfg.get("soft_delete_90d_and_purge_protection", False) or not kv_cfg.get("private_link_vaultcore_isolated", False):
        raise ValueError("VIOLATION [DP-8.2/DP-8.3]: Soft Delete (90d), Purge Protection, and privatelink.vaultcore.azure.net required.")
    gid = f"mcsb-dp5-8-{kv_cfg.get('vault_name', 'hsm')}"
    ACTIVE_RESOURCES.append({"type": "MCSBKeyVaultCertGuard", "id": gid, "endpoint": AZURE_KV_ENDPOINT})
    logging.info("HARDENED: MCSB v2 DP-5..DP-8 CMK, SAN Cert & Vault Guard active -> %s", gid)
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
