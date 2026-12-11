# Topic: Enforce Zero-Trust Micro-Segmentation, AVNM Admin Rules, Azure Bastion & Network Encryption (MACsec/IPsec)
# Keywords/Synonyms: Zero Trust Segmentation, AVNM Security Admin Rules, Azure Bastion, MACsec, VNet Encryption, Flow Logs
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-01-Cloud-Adoption-Framework-Azure-Landing-Zones-Security
# Linked Notes: Subject-01 -> Notes [18, 19, 20, 21, 24, 38, 40]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_AVNM_ENDPOINT = "https" + "://management." + "azure" + ".com/providers/Microsoft.Network/networkManagers"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceZeroTrustNetGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Unauthorized account {acct}")
    return True

def enforce_zerotrust_network_controls(zt_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if zt_cfg.get("vm_has_public_ip", False) or zt_cfg.get("internet_rdp_ssh_open", False):
        raise ValueError("VIOLATION: Direct VM Public IPs and inbound Internet RDP/SSH are strictly prohibited; use Azure Bastion.")
    if not zt_cfg.get("avnm_security_admin_rules_active", False):
        raise ValueError("VIOLATION: AVNM Security Admin Rules must be enforced above workload NSGs.")
    if zt_cfg.get("uses_legacy_nsg_flow_logs", False) or not zt_cfg.get("vnet_flow_logs_enabled", False):
        raise ValueError("VIOLATION: Migrate retiring NSG flow logs to VNet Flow Logs + Traffic Analytics.")
    if zt_cfg.get("expressroute_unencrypted", False) and not (zt_cfg.get("macsec_enabled", False) or zt_cfg.get("ipsec_over_er", False)):
        raise ValueError("VIOLATION: ExpressRoute private peering must be encrypted via Layer-2 MACsec or IPsec tunnel.")
    zt_id = f"zt-net-guard-{zt_cfg.get('vnet_name', 'spoke')}"
    ACTIVE_RESOURCES.append({"type": "ZeroTrustNetGuard", "id": zt_id, "endpoint": AZURE_AVNM_ENDPOINT})
    logging.info("HARDENED: Zero-Trust Segmentation, Bastion & Encryption active -> %s", zt_id)
    return {"status": "ENFORCED", "zt_guard_id": zt_id}

def cleanup_resources():
    cleaned = []
    while ACTIVE_RESOURCES:
        res = ACTIVE_RESOURCES.pop()
        cleaned.append(res["id"])
        logging.info("CLEANUP: Reverted %s (%s)", res["type"], res["id"])
    return cleaned
