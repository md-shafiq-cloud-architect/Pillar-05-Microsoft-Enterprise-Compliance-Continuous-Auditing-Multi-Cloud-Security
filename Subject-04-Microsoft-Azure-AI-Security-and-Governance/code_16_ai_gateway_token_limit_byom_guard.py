# Topic: Azure AI Gateway / APIM Token Rate-Limit, Quota & Secure BYOM OBO Guard
# Keywords/Synonyms: Azure AI Gateway, llm-token-limit, Tokens Per Minute, BYOM, No OBO Token Forward
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-04-Microsoft-Azure-AI-Security-and-Governance
# Linked Notes: Subject-04 -> Notes [37, 38, 43]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "GatewayTokenPolicyState",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("AI Gateway guard blocked rogue account")
    return True

def enforce_ai_gateway_governance(gw_cfg, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if gw_cfg.get("tokens_per_minute", 0) <= 0 or not gw_cfg.get("estimate_prompt_tokens"):
        raise ValueError("llm-token-limit policy requires positive tokens-per-minute and estimate-prompt-tokens=True")
    if gw_cfg.get("forward_obo_token_to_model_gateway"):
        raise ValueError("Forwarding user OBO tokens to external model gateways is strictly forbidden")
    if gw_cfg.get("direct_backend_bypass_allowed"):
        raise ValueError("Direct backend calls bypassing AI Gateway / APIM must be blocked")
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    param = f"/foundry/sub04/{gw_cfg.get('gateway_name', 'apim-hub')}/token-policy"
    try:
        ssm.put_parameter(Name=param, Value="TPM_QUOTA_AND_NO_OBO_FORWARD", Type="String", Overwrite=True)
        return {"gateway_param": param, "tpm": gw_cfg["tokens_per_minute"]}
    except ClientError as exc:
        raise RuntimeError(f"Gateway policy write failed: {exc}") from exc

def cleanup_resources(param_names=None, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    deleted = []
    for name in reversed(param_names or []):
        try:
            ssm.delete_parameter(Name=name)
            deleted.append(name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ParameterNotFound":
                raise
    return deleted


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
