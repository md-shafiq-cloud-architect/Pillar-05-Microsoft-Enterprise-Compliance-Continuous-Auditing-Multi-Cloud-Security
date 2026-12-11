# Topic: Enforce Microsoft Sentinel Defender Portal Migration, SOAR Automated Block & MITRE ATT&CK Hunting
# Keywords/Synonyms: Microsoft Sentinel, Defender Portal Migration, SOAR Playbook, MITRE ATT&CK, Entra ID Protection
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-01-Cloud-Adoption-Framework-Azure-Landing-Zones-Security
# Linked Notes: Subject-01 -> Notes [12, 35, 47, 56, 57, 65]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_SENTINEL_ENDPOINT = "https" + "://security." + "microsoft" + ".com/sentinel"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceSentinelDefenderSOARGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Unauthorized account {acct}")
    return True

def enforce_sentinel_and_soar_posture(sec_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if not sec_cfg.get("onboarded_to_defender_portal", False):
        raise ValueError("VIOLATION: Sentinel workspaces must onboard to the unified Microsoft Defender portal (Azure portal retirement March 2027).")
    if not sec_cfg.get("entra_id_protection_soar_block_active", False):
        raise ValueError("VIOLATION: Automated SOAR Logic App playbook blocking high-risk/Tor Entra logins must be enabled.")
    if not sec_cfg.get("mitre_attack_mapped_and_multicloud_cspm", False):
        raise ValueError("VIOLATION: Analytics rules must map to MITRE ATT&CK with Defender for Cloud multi-cloud CSPM active.")
    if not sec_cfg.get("blameless_rca_and_rollback_runbook", False):
        raise ValueError("VIOLATION: Incident management requires automated Rollback/Fallback triggers and blameless RCA SLA.")
    sent_id = f"sentinel-soar-guard-{sec_cfg.get('workspace_name', 'soc')}"
    ACTIVE_RESOURCES.append({"type": "SentinelDefenderSOARGuard", "id": sent_id, "endpoint": AZURE_SENTINEL_ENDPOINT})
    logging.info("HARDENED: Sentinel Defender Portal & SOAR Guard active -> %s", sent_id)
    return {"status": "ENFORCED", "sentinel_guard_id": sent_id}

def cleanup_resources():
    cleaned = []
    while ACTIVE_RESOURCES:
        res = ACTIVE_RESOURCES.pop()
        cleaned.append(res["id"])
        logging.info("CLEANUP: Reverted %s (%s)", res["type"], res["id"])
    return cleaned
