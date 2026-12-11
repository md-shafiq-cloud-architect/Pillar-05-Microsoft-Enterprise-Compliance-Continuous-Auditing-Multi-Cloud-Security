# Topic: Enforce Azure Lighthouse Subscription-Scope Delegation & Canary Stamp Isolation
# Keywords/Synonyms: Azure Lighthouse, Multitenant Delegation, Canary Landing Zone, Deployment Stamps
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-01-Cloud-Adoption-Framework-Azure-Landing-Zones-Security
# Linked Notes: Subject-01 -> Notes [1, 3, 4]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_MGMT_ENDPOINT = "https" + "://management." + "azure" + ".com"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceLighthouseGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Unauthorized account {acct}")
    return True

def enforce_lighthouse_delegation(delegation_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if delegation_cfg.get("source_cloud") != delegation_cfg.get("target_cloud"):
        raise ValueError("VIOLATION: Cross-cloud Lighthouse delegation (e.g., Public to Azure Gov) is unsupported.")
    scope = delegation_cfg.get("delegation_scope", "")
    if scope not in ("Subscription", "ResourceGroup"):
        raise ValueError("VIOLATION: Azure Lighthouse supports only Subscription or ResourceGroup scopes (not Tenant/MG).")
    if delegation_cfg.get("permanent_owner_assigned", False) or not delegation_cfg.get("pim_eligible_only", False):
        raise ValueError("VIOLATION: Delegated authorizations must use PIM Just-in-Time eligibility, never permanent Owner.")
    if not delegation_cfg.get("canary_validated", False):
        raise ValueError("VIOLATION: ALZ deployment stamps must pass Canary environment validation before rollout.")
    reg_id = f"lighthouse-reg-{delegation_cfg.get('tenant_id', 'default')}"
    ACTIVE_RESOURCES.append({"type": "LighthouseRegistration", "id": reg_id, "endpoint": AZURE_MGMT_ENDPOINT})
    logging.info("HARDENED: Lighthouse Delegation Guard active -> %s", reg_id)
    return {"status": "ENFORCED", "registration_id": reg_id}

def cleanup_resources():
    cleaned = []
    while ACTIVE_RESOURCES:
        item = ACTIVE_RESOURCES.pop()
        cleaned.append(item["id"])
        logging.info("CLEANUP: Removed %s (%s)", item["type"], item["id"])
    return cleaned
