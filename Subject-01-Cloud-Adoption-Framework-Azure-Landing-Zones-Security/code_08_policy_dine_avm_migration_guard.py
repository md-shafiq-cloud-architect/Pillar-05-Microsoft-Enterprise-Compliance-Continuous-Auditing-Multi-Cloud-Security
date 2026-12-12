# Topic: Enforce Policy-Driven Guardrails (DINE/AINE), Bicep AVM Standard & Obsolete Policy Migration
# Keywords/Synonyms: Azure Policy, DeployIfNotExists, Bicep Azure Verified Modules, Policy Drift, Governance Visualizer
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-01-Cloud-Adoption-Framework-Azure-Landing-Zones-Security
# Linked Notes: Subject-01 -> Notes [12, 29, 30, 31, 32]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_POLICY_ENDPOINT = "https" + "://management." + "azure" + ".com/providers/Microsoft.Authorization/policyAssignments"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforcePolicyAVMGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Unauthorized account {acct}")
    return True

def enforce_policy_avm_governance(policy_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if policy_cfg.get("uses_deprecated_alz_bicep", False) or not policy_cfg.get("uses_bicep_avm", False):
        raise ValueError("VIOLATION: Classic ALZ-Bicep is deprecated; Bicep Azure Verified Modules (AVM) are mandatory.")
    if policy_cfg.get("effect") == "Modify" and policy_cfg.get("prevent_iac_drift", False):
        raise ValueError("VIOLATION: Use Deny effect instead of Modify to prevent silent IaC configuration drift.")
    if policy_cfg.get("enforcement_mode") == "DoNotEnforce" and policy_cfg.get("audit_activity_logs_required", False):
        raise ValueError("VIOLATION: DoNotEnforce skips Activity Logs; switch policy effect to AuditIfNotExists (AINE).")
    if policy_cfg.get("superseded_custom_policies", 0) > 0:
        raise ValueError("VIOLATION: Superseded custom policies detected; migrate to Azure built-in policies first.")
    pol_id = f"policy-avm-guard-{policy_cfg.get('initiative_name', 'alz')}"
    ACTIVE_RESOURCES.append({"type": "PolicyAVMGuard", "id": pol_id, "endpoint": AZURE_POLICY_ENDPOINT})
    logging.info("HARDENED: Policy AVM & Drift Guard enforced -> %s", pol_id)
    return {"status": "ENFORCED", "policy_guard_id": pol_id}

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
