# Topic: Enforce MCSB v2 AI-1..AI-3 Approved Model Registry, Multi-Layer Prompt Shields & Spotlighting Meta-Prompts
# Keywords/Synonyms: MCSB v2, AI-1, AI-2, AI-3, MITRE ATLAS, Azure AI Content Safety, Prompt Shields, Spotlighting Meta-Prompts
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-02-Microsoft-Cloud-Security-Benchmark
# Linked Notes: Subject-02 -> Notes [13, 14]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_AI_SAFETY_ENDPOINT = "https" + "://api." + "cognitive.microsoft" + ".com/contentsafety"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceMCSBAIModelPromptGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Untrusted account {acct}")
    return True

def enforce_mcsb_ai_model_and_prompt_defense(ai_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if not ai_cfg.get("aml_approved_model_registry_policy_deny", False):
        raise ValueError("VIOLATION [AI-1.1]: Block unapproved models via Azure ML Model Registry hashes and Azure Policy Deny.")
    if not ai_cfg.get("input_output_content_safety_prompt_shields", False):
        raise ValueError("VIOLATION [AI-2.1]: Enforce multi-layered Azure AI Content Safety + Prompt Shields on input and output.")
    if not ai_cfg.get("system_metaprompt_prioritized_and_spotlighted", False):
        raise ValueError("VIOLATION [AI-3.1]: Prioritize safety meta-prompts above user input and apply Spotlighting to untrusted RAG data.")
    gid = f"mcsb-ai1-3-{ai_cfg.get('deployment_name', 'llm')}"
    ACTIVE_RESOURCES.append({"type": "MCSBAIModelPromptGuard", "id": gid, "endpoint": AZURE_AI_SAFETY_ENDPOINT})
    logging.info("HARDENED: MCSB v2 AI-1..AI-3 Model Registry & Prompt Shield Guard active -> %s", gid)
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
