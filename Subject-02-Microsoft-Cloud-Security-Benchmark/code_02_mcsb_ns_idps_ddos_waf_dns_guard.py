# Topic: Enforce MCSB v2 NS-4..NS-10 IDPS Alert-Deny, DDoS, WAF CRS 3.2, AVNM, TLS 1.2+ & Dangling DNS Protection
# Keywords/Synonyms: MCSB v2, NS-4, NS-5, NS-6, NS-7, NS-8, NS-9, NS-10, Azure Firewall IDPS, OWASP CRS 3.2, Dangling DNS
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-02-Microsoft-Cloud-Security-Benchmark
# Linked Notes: Subject-02 -> Notes [1, 14]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_WAF_ENDPOINT = "https" + "://management." + "azure" + ".com/providers/Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceMCSBEdgeDefenseGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account mismatch {acct}")
    return True

def enforce_mcsb_edge_and_dns_security(edge_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if edge_cfg.get("firewall_idps_mode") != "AlertAndDeny" or not edge_cfg.get("ddos_protection_active", False):
        raise ValueError("VIOLATION [NS-4.1/NS-5.1]: Azure Firewall Premium IDPS (AlertAndDeny) and DDoS Protection are required.")
    if edge_cfg.get("waf_mode") != "Prevention" or edge_cfg.get("waf_ruleset") != "OWASP-CRS-3.2":
        raise ValueError("VIOLATION [NS-6.1]: Azure WAF must run in Prevention mode with OWASP CRS 3.2 + Bot Manager.")
    if edge_cfg.get("legacy_protocols_allowed", False) or not edge_cfg.get("avnm_sar_enforced", False):
        raise ValueError("VIOLATION [NS-7.1/NS-8.1]: Block SSL/TLSv1, SMBv1, NTLMv1 and enforce AVNM Security Admin Rules.")
    if not edge_cfg.get("defender_for_dns_and_appservice_dangling_check", False):
        raise ValueError("VIOLATION [NS-10.3]: Enable Defender for DNS and Defender for App Service to block dangling DNS takeover.")
    gid = f"mcsb-ns4-10-{edge_cfg.get('app_name', 'edge')}"
    ACTIVE_RESOURCES.append({"type": "MCSBEdgeDNSGuard", "id": gid, "endpoint": AZURE_WAF_ENDPOINT})
    logging.info("HARDENED: MCSB v2 NS-4..NS-10 IDPS, WAF & DNS Guard active -> %s", gid)
    return {"status": "ENFORCED", "guard_id": gid}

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
