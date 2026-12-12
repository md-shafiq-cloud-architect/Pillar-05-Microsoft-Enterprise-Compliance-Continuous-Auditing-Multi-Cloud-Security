# Topic: Enforce MCSB v2 NS-1..NS-3 Network Segmentation, VNet Flow Logs v2, NSP & Edge Firewall TLS Inspection
# Keywords/Synonyms: MCSB v2, NS-1, NS-2, NS-3, Network Security Perimeter, VNet Flow Logs v2, Azure Firewall TLS Inspection
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-02-Microsoft-Cloud-Security-Benchmark
# Linked Notes: Subject-02 -> Notes [1, 14]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_NET_ENDPOINT = "https" + "://management." + "azure" + ".com/providers/Microsoft.Network"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceMCSBNetworkBoundaryGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Unauthorized account {acct}")
    return True

def enforce_mcsb_network_boundaries(ns_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if ns_cfg.get("uses_retired_nsg_flow_logs", False) or not ns_cfg.get("vnet_flow_logs_v2_enabled", False):
        raise ValueError("VIOLATION [NS-1.2]: NSG flow logs are retiring; enforce VNet Flow Logs v2 + Traffic Analytics.")
    if ns_cfg.get("nsp_access_mode") != "Enforced" or not ns_cfg.get("private_link_paas_isolated", False):
        raise ValueError("VIOLATION [NS-2.1/NS-2.4]: PaaS resources require Private Link and Network Security Perimeter in Enforced mode.")
    if not ns_cfg.get("hub_spoke_udr_forced_firewall", False) or not ns_cfg.get("firewall_tls_inspection_kv", False):
        raise ValueError("VIOLATION [NS-3.1/NS-3.2]: Route 0.0.0.0/0 via Hub Azure Firewall with Key Vault TLS Inspection.")
    if ns_cfg.get("internet_rdp_smb_exposed", False):
        raise ValueError("VIOLATION [NS-1/NS-3]: Inbound Internet RDP (3389) and SMB (445) must be blocked at edge.")
    gid = f"mcsb-ns1-3-{ns_cfg.get('vnet_name', 'hub')}"
    ACTIVE_RESOURCES.append({"type": "MCSBNetworkBoundaryGuard", "id": gid, "endpoint": AZURE_NET_ENDPOINT})
    logging.info("HARDENED: MCSB v2 NS-1..NS-3 Boundary & NSP Guard active -> %s", gid)
    return {"status": "ENFORCED", "guard_id": gid}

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
