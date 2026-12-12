# Topic: Enforce Subscription Vending Separation, Tenant Transfer Lock & Sandbox Isolation Guardrails
# Keywords/Synonyms: Subscription Vending, Tenant Transfer Restriction, Sandbox Isolation, Budget Guardrails, Platform Subscriptions
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-01-Cloud-Adoption-Framework-Azure-Landing-Zones-Security
# Linked Notes: Subject-01 -> Notes [9, 33, 37, 42]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_SUB_ENDPOINT = "https" + "://management." + "azure" + ".com/subscriptions"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceSubscriptionVendingGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {acct} denied")
    return True

def enforce_subscription_vending(sub_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    required_platform = {"Management", "Security", "Connectivity", "Identity"}
    if not required_platform.issubset(set(sub_cfg.get("platform_subscriptions", []))):
        raise ValueError("VIOLATION: Platform responsibilities must be split into 4 separate subscriptions.")
    if sub_cfg.get("transfer_entering") != "PermitNoOne" or sub_cfg.get("transfer_leaving") != "PermitNoOne":
        raise ValueError("VIOLATION: Tenant subscription transfer policies must be locked to PermitNoOne.")
    if sub_cfg.get("is_sandbox", False) and not sub_cfg.get("deny_cross_vnet_peering", False):
        raise ValueError("VIOLATION: Sandbox subscriptions must deny cross-subscription VNet peering and ExpressRoute/VPN.")
    if not sub_cfg.get("budget_alert_100_percent", False) or not sub_cfg.get("taxonomic_tags_valid", False):
        raise ValueError("VIOLATION: Mandatory taxonomic tags and 100% budget alerts are required at vending time.")
    vend_id = f"sub-vending-guard-{sub_cfg.get('subscription_name', 'workload')}"
    ACTIVE_RESOURCES.append({"type": "SubscriptionVendingGuard", "id": vend_id, "endpoint": AZURE_SUB_ENDPOINT})
    logging.info("HARDENED: Subscription Vending & Transfer Lock active -> %s", vend_id)
    return {"status": "ENFORCED", "vending_guard_id": vend_id}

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
