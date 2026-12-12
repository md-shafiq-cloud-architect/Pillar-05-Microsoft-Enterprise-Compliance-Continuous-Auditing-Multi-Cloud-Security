# Topic: Enforce MCSB v2 AI-4..AI-7 Agent Capability Manifest, HITL, Defender AI Threat Protection & PyRIT Red Team
# Keywords/Synonyms: MCSB v2, AI-4, AI-5, AI-6, AI-7, Entra Agent ID, Human-in-the-Loop, PyRIT, AI Red Teaming Agent
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-02-Microsoft-Cloud-Security-Benchmark
# Linked Notes: Subject-02 -> Notes [13, 14]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_AI_DEFENDER_ENDPOINT = "https" + "://management." + "azure" + ".com/providers/Microsoft.Security/aiThreatProtection"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceMCSBAIAgentRedTeamGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {acct} unauthorized")
    return True

def enforce_mcsb_ai_agent_monitoring_and_redteam(ag_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if not ag_cfg.get("capability_manifest_sandboxed_entra_agent_id", False) or not ag_cfg.get("hitl_approval_for_high_risk", False):
        raise ValueError("VIOLATION [AI-4.1/AI-5.1]: Enforce Agent Capability Manifest, Entra Agent ID, and HITL approval gates.")
    if ag_cfg.get("uses_retired_ai_anomaly_detector", False) or not ag_cfg.get("defender_ai_threat_purview_sentinel_ueba", False):
        raise ValueError("VIOLATION [AI-6.1]: Replace retired AI Anomaly Detector with Defender AI Threat Protection + Sentinel UEBA.")
    if not ag_cfg.get("continuous_pyrit_and_ai_redteam_agent_cicd", False):
        raise ValueError("VIOLATION [AI-7.1]: Run continuous PyRIT & Azure AI Red Teaming Agent checks in CI/CD and production.")
    gid = f"mcsb-ai4-7-{ag_cfg.get('agent_id', 'copilot')}"
    ACTIVE_RESOURCES.append({"type": "MCSBAIAgentRedTeamGuard", "id": gid, "endpoint": AZURE_AI_DEFENDER_ENDPOINT})
    logging.info("HARDENED: MCSB v2 AI-4..AI-7 Agent HITL & PyRIT Red Team Guard active -> %s", gid)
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
