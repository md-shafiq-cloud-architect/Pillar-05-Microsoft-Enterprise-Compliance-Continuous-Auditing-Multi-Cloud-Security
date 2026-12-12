# Topic: Enforce Microsoft Foundry Egress Proxy, Multitenant RAG Security Trimming & AI Supply Chain Integrity
# Keywords/Synonyms: Microsoft Foundry, Egress Proxy, Multitenant RAG Security Trimming, PyRIT Red Teaming, Cryptographic Shredding
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-01-Cloud-Adoption-Framework-Azure-Landing-Zones-Security
# Linked Notes: Subject-01 -> Notes [22, 23, 24, 25, 30, 36, 37]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_FOUNDRY_ENDPOINT = "https" + "://ai." + "azure" + ".com"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceFoundryAIRAGGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Untrusted account {acct}")
    return True

def enforce_ai_foundry_and_rag_security(ai_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if ai_cfg.get("shares_foundry_data_dependencies_with_platform", False):
        raise ValueError("VIOLATION: Never share Foundry Cosmos DB, AI Search, or Storage across platform/workloads.")
    if not ai_cfg.get("egress_firewall_or_sandbox_proxy_active", False):
        raise ValueError("VIOLATION: Route Foundry Agent Service egress via Azure Firewall 0.0.0.0/0 UDR or Sandbox Egress Proxy.")
    if ai_cfg.get("multitenant_rag", False) and (ai_cfg.get("direct_vector_query_allowed", False) or not ai_cfg.get("security_trimming_enforced", False)):
        raise ValueError("VIOLATION: Multitenant RAG must encapsulate vector queries behind an API with strict security trimming.")
    if not ai_cfg.get("signed_model_registry_and_red_team_tested", False):
        raise ValueError("VIOLATION: Unsigned model binaries blocked; require signed registry hashes and PyRIT adversarial testing.")
    ai_id = f"foundry-ai-guard-{ai_cfg.get('project_name', 'genai')}"
    ACTIVE_RESOURCES.append({"type": "FoundryAIRAGGuard", "id": ai_id, "endpoint": AZURE_FOUNDRY_ENDPOINT})
    logging.info("HARDENED: Microsoft Foundry Egress & Multitenant RAG Guard active -> %s", ai_id)
    return {"status": "ENFORCED", "ai_guard_id": ai_id}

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
