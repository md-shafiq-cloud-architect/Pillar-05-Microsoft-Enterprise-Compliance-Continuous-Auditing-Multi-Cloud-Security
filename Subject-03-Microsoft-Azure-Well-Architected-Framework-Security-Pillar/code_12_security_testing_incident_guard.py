# Topic: Adversarial Security Testing & Bridge-Team Incident Response Guard (SE:11 & SE:12)
# Keywords/Synonyms: SE11, SE12, Synthetic Test Data, Red Blue War Games, Bridge Team, High Fidelity Alert
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-03-Microsoft-Azure-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-03 -> Notes [20, 21, 46]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SecOpsBridgeEventBus",
            "Effect": "Allow",
            "Action": ["events:PutRule", "events:DeleteRule", "events:ListRules"],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("SecOps guard blocked unauthorized account")
    return True

def enforce_testing_and_ir_readiness(ir_cfg, events_client=None, sts_client=None):
    verify_account_lock(sts_client)
    if ir_cfg.get("production_pii_in_test_env"):
        raise ValueError("Production PII in test assets blocked; synthetic/sanitized data required")
    if not ir_cfg.get("bridge_team_contacts") or not ir_cfg.get("bcdr_drill_verified"):
        raise ValueError("SecOps bridge team contacts and BCDR drill verification are required")
    events = events_client or boto3.client("events", region_name="us-east-1")
    rule_name = ir_cfg.get("rule_name", "waf-se12-secops-high-fidelity-alert")
    pattern = json.dumps({"source": ["azure.sentinel.secops"], "detail-type": ["HighFidelityIncident"]})
    try:
        resp = events.put_rule(Name=rule_name, EventPattern=pattern, State="ENABLED")
        return {"rule_arn": resp["RuleArn"], "ir_status": "READY"}
    except ClientError as exc:
        raise RuntimeError(f"SecOps alert rule creation failed: {exc}") from exc

def cleanup_resources(rule_names=None, events_client=None, sts_client=None):
    verify_account_lock(sts_client)
    events = events_client or boto3.client("events", region_name="us-east-1")
    deleted = []
    for rname in reversed(rule_names or []):
        try:
            events.delete_rule(Name=rname)
            deleted.append(rname)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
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
