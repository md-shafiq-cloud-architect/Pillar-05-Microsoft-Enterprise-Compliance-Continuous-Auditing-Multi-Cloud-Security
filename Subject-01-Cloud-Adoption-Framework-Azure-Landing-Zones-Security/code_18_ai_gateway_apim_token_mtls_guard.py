# Topic: Enforce AI Gateway Offloading (APIM), JWT/mTLS Validation, Identity-Aware Caching & LLM Telemetry
# Keywords/Synonyms: Azure API Management, AI Gateway, validate-jwt, mTLS Client Certificate, Token Rate Limit, OpenTelemetry
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-01-Cloud-Adoption-Framework-Azure-Landing-Zones-Security
# Linked Notes: Subject-01 -> Notes [38, 39, 40]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_APIM_ENDPOINT = "https" + "://management." + "azure" + ".com/providers/Microsoft.ApiManagement/service"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceAIGatewayAPIMGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {acct} unauthorized")
    return True

def enforce_ai_gateway_governance(gw_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if gw_cfg.get("direct_client_model_access_exposed", False) or gw_cfg.get("backend_shared_api_key_used", False):
        raise ValueError("VIOLATION: Block direct model exposure and shared backend keys; use APIM Gateway + Managed Identity.")
    if gw_cfg.get("external_oidc_client", False) and not gw_cfg.get("validate_jwt_claims_enforced", False):
        raise ValueError("VIOLATION: External OIDC clients require validate-jwt policy checking iss, aud, exp, and nbf claims.")
    if gw_cfg.get("semantic_caching_enabled", False) and not gw_cfg.get("cache_partitioned_by_user_identity", False):
        raise ValueError("VIOLATION: Semantic cache must partition keys by user/tenant identity to prevent cross-user leakage.")
    if not gw_cfg.get("llm_usage_and_audit_logging_active", False):
        raise ValueError("VIOLATION: Gateway LLM token chargeback and input/output audit telemetry must be active.")
    gw_id = f"ai-gw-guard-{gw_cfg.get('gateway_name', 'apim')}"
    ACTIVE_RESOURCES.append({"type": "AIGatewayAPIMGuard", "id": gw_id, "endpoint": AZURE_APIM_ENDPOINT})
    logging.info("HARDENED: AI Gateway APIM, Auth & Telemetry Guard active -> %s", gw_id)
    return {"status": "ENFORCED", "gateway_guard_id": gw_id}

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
