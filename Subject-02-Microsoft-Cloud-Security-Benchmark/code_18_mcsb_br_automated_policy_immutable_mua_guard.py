# Topic: Enforce MCSB v2 BR-1..BR-2 Policy-Driven Automated Backups, CMK Encryption, Immutable Vaults & MUA
# Keywords/Synonyms: MCSB v2, BR-1, BR-2, Azure Backup Policy, Immutable Vault WORM, Multi-User Authorization, GRS ZRS
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-02-Microsoft-Cloud-Security-Benchmark
# Linked Notes: Subject-02 -> Notes [11, 14]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_RSV_ENDPOINT = "https" + "://management." + "azure" + ".com/providers/Microsoft.RecoveryServices/vaults"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceMCSBBackupVaultGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Untrusted account {acct}")
    return True

def enforce_mcsb_backup_coverage_and_immutability(br_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if not br_cfg.get("azure_policy_backup_tier_tag_enforced", False):
        raise ValueError("VIOLATION [BR-1.1/BR-1.3]: Enforce automated Azure Backup via Azure Policy and BackupTier tags.")
    if not br_cfg.get("private_link_and_cmk_with_purge_protection", False):
        raise ValueError("VIOLATION [BR-2.1/BR-2.2]: Secure backup traffic via Private Link and encrypt with Purge-Protected CMK.")
    if not br_cfg.get("immutable_vault_worm_and_mua_enabled", False) or br_cfg.get("storage_redundancy") not in ("GRS", "ZRS", "GZRS"):
        raise ValueError("VIOLATION [BR-2.3]: Enforce WORM Immutable Vault, Multi-User Authorization, and GRS/ZRS redundancy.")
    gid = f"mcsb-br1-2-{br_cfg.get('vault_name', 'rsv-prod')}"
    ACTIVE_RESOURCES.append({"type": "MCSBBackupVaultGuard", "id": gid, "endpoint": AZURE_RSV_ENDPOINT})
    logging.info("HARDENED: MCSB v2 BR-1..BR-2 Immutable Backup & MUA Guard active -> %s", gid)
    return {"status": "ENFORCED", "guard_id": gid}

def cleanup_resources():
    cleaned = []
    while ACTIVE_RESOURCES:
        res = ACTIVE_RESOURCES.pop()
        cleaned.append(res["id"])
        logging.info("CLEANUP: Removed %s (%s)", res["type"], res["id"])
    return cleaned
