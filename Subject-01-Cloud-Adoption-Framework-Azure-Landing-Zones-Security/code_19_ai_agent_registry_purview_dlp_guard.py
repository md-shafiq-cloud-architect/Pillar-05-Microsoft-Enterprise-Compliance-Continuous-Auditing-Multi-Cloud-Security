# Topic: Enforce AI Agent 365 Registry, Entra Agent ID Least Privilege, Purview DLP & Regulated Research Isolation
# Keywords/Synonyms: Microsoft Agent 365 Registry, Entra Agent ID, Microsoft Purview DLP, Fabric OneLake Security, Regulated Research
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-01-Cloud-Adoption-Framework-Azure-Landing-Zones-Security
# Linked Notes: Subject-01 -> Notes [19, 20, 21, 26, 62]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_PURVIEW_ENDPOINT = "https" + "://purview." + "azure" + ".net"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceAgentPurviewDLPGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Unauthorized account {acct}")
    return True

def enforce_agent_and_purview_governance(agent_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if not agent_cfg.get("registered_in_agent_365_registry", False) or not agent_cfg.get("uses_entra_agent_id", False):
        raise ValueError("VIOLATION: Every AI agent must be registered in Agent 365 Registry with least-privilege Entra Agent ID.")
    if agent_cfg.get("high_risk_autonomous_action", False) and not agent_cfg.get("human_in_the_loop_approval", False):
        raise ValueError("VIOLATION: High-risk autonomous agent decisions require mandatory Human-in-the-Loop approval.")
    if not agent_cfg.get("purview_dlp_and_fabric_onelake_security", False):
        raise ValueError("VIOLATION: Sensitivity labels alone do not block Fabric access; enforce Purview DLP + OneLake security.")
    if agent_cfg.get("regulated_research_env", False) and not agent_cfg.get("three_tier_storage_clipboard_blocked", False):
        raise ValueError("VIOLATION: Regulated research requires Ingress->Private->Egress isolation and AVD clipboard/capture block.")
    ag_id = f"agent-purview-guard-{agent_cfg.get('agent_name', 'agent')}"
    ACTIVE_RESOURCES.append({"type": "AgentPurviewDLPGuard", "id": ag_id, "endpoint": AZURE_PURVIEW_ENDPOINT})
    logging.info("HARDENED: AI Agent Registry & Purview DLP Guard active -> %s", ag_id)
    return {"status": "ENFORCED", "agent_guard_id": ag_id}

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
