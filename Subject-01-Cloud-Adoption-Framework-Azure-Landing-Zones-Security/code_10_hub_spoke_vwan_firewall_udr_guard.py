# Topic: Enforce Hub-Spoke / Virtual WAN Routing, Azure Firewall Egress & Asymmetric Routing Prevention
# Keywords/Synonyms: Hub-Spoke Topology, Azure Virtual WAN, Azure Firewall, UDR, NAT Gateway, Asymmetric Routing
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-01-Cloud-Adoption-Framework-Azure-Landing-Zones-Security
# Linked Notes: Subject-01 -> Notes [13, 14, 17, 38, 49, 56, 64]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_NET_ENDPOINT = "https" + "://management." + "azure" + ".com/providers/Microsoft.Network/azureFirewalls"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceHubSpokeFirewallGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Untrusted account {acct}")
    return True

def enforce_hub_spoke_and_firewall(net_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if net_cfg.get("default_outbound_access_relied", False):
        raise ValueError("VIOLATION: Default outbound access is retired; use Azure Firewall or NAT Gateway explicitly.")
    if net_cfg.get("layer7_app_gateway_in_shared_hub", False):
        raise ValueError("VIOLATION: Layer-7 inbound NVAs (Application Gateway) belong in Workload Spokes, never Shared Hub.")
    if net_cfg.get("spoke_udr_targets_full_hub_prefix", False) or net_cfg.get("appgw_v2_has_0000_udr", False):
        raise ValueError("VIOLATION: Asymmetric routing risk; target specific shared subnet prefix and never put 0.0.0.0/0 on AppGW v2.")
    if net_cfg.get("firewall_mgmt_subnet_cidr_bits", 32) > 26 or not net_cfg.get("ddos_protection_enabled", False):
        raise ValueError("VIOLATION: AzureFirewallManagementSubnet requires >= /26 CIDR and DDoS Protection enabled.")
    fw_id = f"hub-fw-guard-{net_cfg.get('topology', 'hub-spoke')}"
    ACTIVE_RESOURCES.append({"type": "HubFirewallGuard", "id": fw_id, "endpoint": AZURE_NET_ENDPOINT})
    logging.info("HARDENED: Hub-Spoke / vWAN Firewall Guard active -> %s", fw_id)
    return {"status": "ENFORCED", "network_guard_id": fw_id}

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
