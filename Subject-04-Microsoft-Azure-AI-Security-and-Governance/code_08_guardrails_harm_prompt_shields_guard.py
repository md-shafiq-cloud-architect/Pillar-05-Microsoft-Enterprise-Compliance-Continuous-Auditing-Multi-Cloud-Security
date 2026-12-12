# Topic: Core Harm Content Filters, Prompt Shields & Base-64 Spotlighting Guard
# Keywords/Synonyms: DefaultV2, Prompt Shields, Document Attacks, Spotlighting Base64, XML Delimiters
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-04-Microsoft-Azure-AI-Security-and-Governance
# Linked Notes: Subject-04 -> Notes [13, 15, 16, 20, 21]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "GuardrailPolicyRegistry",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Guardrails filter guard blocked unauthorized account")
    return True

def enforce_guardrails_and_shields(gr_cfg, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if gr_cfg.get("use_retired_custom_categories"):
        raise ValueError("Custom Categories Standard/Rapid APIs are retired; use Prompt Shields or Blocklists")
    if not gr_cfg.get("user_prompt_shield") or not gr_cfg.get("document_prompt_shield"):
        raise ValueError("Both User Prompt Shields and Document Attack Shields must be enabled")
    if not gr_cfg.get("documents_xml_delimited"):
        raise ValueError("External documents must be wrapped in <documents> delimiters and JSON-escaped")
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    param = f"/foundry/sub04/{gr_cfg.get('guardrail_name', 'prod-rai-policy')}/shields"
    try:
        ssm.put_parameter(Name=param, Value="SHIELDS_AND_CORE_HARM_ENFORCED", Type="String", Overwrite=True)
        return {"guardrail_param": param, "shields": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"Guardrail state write failed: {exc}") from exc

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
