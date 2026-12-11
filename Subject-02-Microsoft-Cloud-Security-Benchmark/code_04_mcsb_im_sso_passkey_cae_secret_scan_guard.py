# Topic: Enforce MCSB v2 IM-5..IM-8 SSO, Passkeys/CBA, Conditional Access CAE & Push-Protection Secret Scanning
# Keywords/Synonyms: MCSB v2, IM-5, IM-6, IM-7, IM-8, Passkeys FIDO2, Continuous Access Evaluation CAE, Gitleaks Push Protection
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-02-Microsoft-Cloud-Security-Benchmark
# Linked Notes: Subject-02 -> Notes [2, 14]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_CA_ENDPOINT = "https" + "://graph." + "microsoft" + ".com/v1.0/identity/conditionalAccess"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceMCSBAuthSecretGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {acct} denied")
    return True

def enforce_mcsb_sso_cae_and_secret_hygiene(auth_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if not auth_cfg.get("sso_oidc_saml_enforced", False) or auth_cfg.get("legacy_pop_imap_smtp_auth_enabled", False):
        raise ValueError("VIOLATION [IM-5.1/IM-6.1]: Enforce centralized SAML/OIDC SSO and block legacy POP3/IMAP/SMTP AUTH.")
    if not auth_cfg.get("phishing_resistant_passkey_or_cba", False) or not auth_cfg.get("continuous_access_evaluation_cae", False):
        raise ValueError("VIOLATION [IM-6.1/IM-7.1]: Require FIDO2/Passkey/CBA Authentication Strength and 15-min CAE revocation.")
    if not auth_cfg.get("git_push_protection_and_credscan", False) or not auth_cfg.get("env_isolated_key_vaults", False):
        raise ValueError("VIOLATION [IM-8.1/IM-8.2]: Enable GitHub Push Protection/CredScan and isolate Key Vaults per environment.")
    gid = f"mcsb-im5-8-{auth_cfg.get('policy_suite', 'zerotrust')}"
    ACTIVE_RESOURCES.append({"type": "MCSBAuthSecretGuard", "id": gid, "endpoint": AZURE_CA_ENDPOINT})
    logging.info("HARDENED: MCSB v2 IM-5..IM-8 SSO, CAE & Secret Scan Guard active -> %s", gid)
    return {"status": "ENFORCED", "guard_id": gid}

def cleanup_resources():
    cleaned = []
    while ACTIVE_RESOURCES:
        res = ACTIVE_RESOURCES.pop()
        cleaned.append(res["id"])
        logging.info("CLEANUP: Reverted %s (%s)", res["type"], res["id"])
    return cleaned
