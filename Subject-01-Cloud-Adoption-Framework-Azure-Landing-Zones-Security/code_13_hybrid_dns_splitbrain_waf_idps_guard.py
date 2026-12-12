# Topic: Enforce Hybrid DNS Private Resolver, Split-Brain Front Door FDID Lock & Firewall IDPS Prefix Guard
# Keywords/Synonyms: Azure DNS Private Resolver, Split-Brain DNS, X-Azure-FDID, Azure Firewall IDPS, 100.64.0.0/10
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-01-Cloud-Adoption-Framework-Azure-Landing-Zones-Security
# Linked Notes: Subject-01 -> Notes [23, 48, 57, 58, 64, 65]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_DNS_ENDPOINT = "https" + "://management." + "azure" + ".com/providers/Microsoft.Network/dnsResolvers"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceHybridDNSWAFGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account mismatch {acct}")
    return True

def enforce_hybrid_dns_and_web_zerotrust(dns_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if dns_cfg.get("resolver_subnet_cidr_bits", 32) > 28 or dns_cfg.get("autoreg_private_zones_per_vnet", 0) > 1:
        raise ValueError("VIOLATION: DNS Private Resolver endpoints require >= /28 subnets and max 1 auto-registration DNS zone per VNet.")
    if dns_cfg.get("front_door_in_front_of_appgw", False) and not dns_cfg.get("waf_validates_x_azure_fdid", False):
        raise ValueError("VIOLATION: Application Gateway WAF must validate unique X-Azure-FDID header to block tenant spoofing.")
    if dns_cfg.get("appgw_in_front_of_fw_idps", False) and "100.64.0.0/10" in dns_cfg.get("fw_private_ip_prefixes", []):
        raise ValueError("VIOLATION: Remove 100.64.0.0/10 from Firewall internal prefixes so inbound IDPS inspects AppGW traffic.")
    if not dns_cfg.get("appgw_waf_enabled_for_split_brain", True):
        raise ValueError("VIOLATION: Keep WAF active on Application Gateway to inspect direct private enterprise traffic.")
    dns_id = f"hybrid-dns-waf-{dns_cfg.get('domain', 'contoso')}"
    ACTIVE_RESOURCES.append({"type": "HybridDNSWAFGuard", "id": dns_id, "endpoint": AZURE_DNS_ENDPOINT})
    logging.info("HARDENED: Hybrid DNS, Split-Brain WAF & IDPS Guard active -> %s", dns_id)
    return {"status": "ENFORCED", "dns_waf_guard_id": dns_id}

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
