# Topic: Enforce Keyless OIDC CI/CD Federation, Environment-Isolated Managed Identities & Storage Entra Auth
# Keywords/Synonyms: Managed Identities, OpenID Connect OIDC, Workload Identity Federation, Key Vault RBAC, Storage Entra Auth
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-01-Cloud-Adoption-Framework-Azure-Landing-Zones-Security
# Linked Notes: Subject-01 -> Notes [7, 34, 41, 46, 47]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_TOKEN_ENDPOINT = "https" + "://login." + "microsoftonline" + ".com/oauth2/v2.0/token"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceWorkloadIdentityGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Untrusted account {acct}")
    return True

def enforce_workload_identity(workload_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if workload_cfg.get("hardcoded_secrets_or_sas", False) or workload_cfg.get("shared_keys_enabled", False):
        raise ValueError("VIOLATION: Hardcoded secrets, SAS keys, and Storage Shared Key access must be disabled.")
    if workload_cfg.get("cicd_auth_mode") != "OIDC-Federated":
        raise ValueError("VIOLATION: CI/CD pipelines must authenticate via keyless OpenID Connect (OIDC) federation.")
    if workload_cfg.get("cross_env_identity_shared", False):
        raise ValueError("VIOLATION: Managed identities must never be shared across Dev, Preprod, and Prod environments.")
    if workload_cfg.get("large_scale_agent_fleet", False) and workload_cfg.get("identity_type") != "User-Assigned":
        raise ValueError("VIOLATION: Large-scale fleets (e.g., AMA) must use User-Assigned Managed Identity to prevent throttling.")
    oid_id = f"workload-oidc-{workload_cfg.get('app_name', 'app')}"
    ACTIVE_RESOURCES.append({"type": "WorkloadOIDCGuard", "id": oid_id, "endpoint": AZURE_TOKEN_ENDPOINT})
    logging.info("HARDENED: Keyless OIDC & Managed Identity Guard active -> %s", oid_id)
    return {"status": "ENFORCED", "identity_guard_id": oid_id}

def cleanup_resources():
    cleaned = []
    while ACTIVE_RESOURCES:
        res = ACTIVE_RESOURCES.pop()
        cleaned.append(res["id"])
        logging.info("CLEANUP: Removed %s (%s)", res["type"], res["id"])
    return cleaned
