# Topic: Enforce DevSecOps IaC Shift-Left Scanning, Deployment Stacks Drift Lock & DevOps RBAC Isolation
# Keywords/Synonyms: DevSecOps IaC, Azure Deployment Stacks, GitHub Advanced Security, 4-Eyes Principle, DevOps RBAC
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-01-Cloud-Adoption-Framework-Azure-Landing-Zones-Security
# Linked Notes: Subject-01 -> Notes [32, 34, 41, 55]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_STACKS_ENDPOINT = "https" + "://management." + "azure" + ".com/providers/Microsoft.Resources/deploymentStacks"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceDevSecOpsIaCGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account mismatch {acct}")
    return True

def enforce_devsecops_iac_pipeline(iac_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if not iac_cfg.get("four_eyes_peer_review_enforced", False) or iac_cfg.get("branch_policy_bypass_allowed", False):
        raise ValueError("VIOLATION: 4-eyes peer review and non-bypassable branch policies are mandatory on main branches.")
    if not iac_cfg.get("ghas_secret_push_and_defender_devops_scan", False):
        raise ValueError("VIOLATION: GitHub Advanced Security secret push protection and Defender for DevOps scan required.")
    if iac_cfg.get("deployment_stack_deny_settings") != "DenyWriteAndDelete":
        raise ValueError("VIOLATION: Azure Deployment Stacks must enforce DenyWriteAndDelete to block out-of-band drift.")
    if iac_cfg.get("devops_uses_pat_tokens", False) or iac_cfg.get("onprem_ad_admin_synced_to_devops", False):
        raise ValueError("VIOLATION: Disable long-lived PATs; use Entra ID groups and isolate on-prem AD admins from DevOps.")
    stk_id = f"devsecops-stack-guard-{iac_cfg.get('repo_name', 'alz-iac')}"
    ACTIVE_RESOURCES.append({"type": "DevSecOpsIaCGuard", "id": stk_id, "endpoint": AZURE_STACKS_ENDPOINT})
    logging.info("HARDENED: DevSecOps IaC & Deployment Stacks Guard active -> %s", stk_id)
    return {"status": "ENFORCED", "iac_guard_id": stk_id}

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
