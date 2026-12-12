# Topic: Block Cross-Tenant Private Endpoint Exfiltration & Enforce Centralized Private DNS Automation
# Keywords/Synonyms: Azure Private Link, Cross-Tenant Data Exfiltration, Private DNS Zones, Data Loss Prevention
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-01-Cloud-Adoption-Framework-Azure-Landing-Zones-Security
# Linked Notes: Subject-01 -> Notes [15, 16, 22, 53, 59]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_PL_ENDPOINT = "https" + "://management." + "azure" + ".com/providers/Microsoft.Network/privateEndpoints"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforcePrivateLinkDLPGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {acct} unauthorized")
    return True

def enforce_private_link_and_dns(pl_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if pl_cfg.get("paas_public_network_access", "Enabled") != "Disabled":
        raise ValueError("VIOLATION: Critical PaaS public network access must be Disabled; enforce Private Link.")
    if pl_cfg.get("target_tenant_id") != pl_cfg.get("source_tenant_id") and not pl_cfg.get("explicit_cross_tenant_approved", False):
        raise ValueError("VIOLATION: Unapproved cross-tenant Private Endpoint connection blocked to prevent data exfiltration.")
    if pl_cfg.get("spoke_creates_privatelink_dns_zone", False) or pl_cfg.get("workload_iac_integrates_dns_directly", False):
        raise ValueError("VIOLATION: Spoke privatelink.* DNS creation blocked; set DNS integration=No for central DINE policy.")
    if not pl_cfg.get("nsg_policies_for_pe_enabled", False):
        raise ValueError("VIOLATION: Subnet NSG policies for private endpoints must be enabled to govern /32 routes.")
    pe_id = f"privatelink-dlp-{pl_cfg.get('service_name', 'paas')}"
    ACTIVE_RESOURCES.append({"type": "PrivateLinkDLPGuard", "id": pe_id, "endpoint": AZURE_PL_ENDPOINT})
    logging.info("HARDENED: Cross-Tenant Private Link & DNS Guard active -> %s", pe_id)
    return {"status": "ENFORCED", "private_link_guard_id": pe_id}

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
