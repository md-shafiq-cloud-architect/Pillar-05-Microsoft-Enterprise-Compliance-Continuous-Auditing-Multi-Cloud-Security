# Topic: Enforce OpenTelemetry Correlation IDs, PII Log Masking, Governance Visualizer Lock & Chaos Resilience
# Keywords/Synonyms: OpenTelemetry, Correlation ID, PII Data Masking, Azure Chaos Studio, Azure Governance Visualizer
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-01-Cloud-Adoption-Framework-Azure-Landing-Zones-Security
# Linked Notes: Subject-01 -> Notes [16, 17, 18, 51, 63, 66]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_MONITOR_ENDPOINT = "https" + "://management." + "azure" + ".com/providers/Microsoft.Insights"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceObservabilityChaosGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account mismatch {acct}")
    return True

def enforce_observability_and_chaos_resilience(obs_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if not obs_cfg.get("opentelemetry_correlation_id_enabled", False) or obs_cfg.get("pii_logged_in_plaintext", False):
        raise ValueError("VIOLATION: OpenTelemetry UTC/Correlation IDs are mandatory and plaintext PII in logs is strictly forbidden.")
    if obs_cfg.get("gov_visualizer_public_or_unauthenticated", False):
        raise ValueError("VIOLATION: Azure Governance Visualizer reports must be locked behind Entra ID Auth + Private Endpoint.")
    if not obs_cfg.get("composite_sla_and_chaos_studio_validated", False):
        raise ValueError("VIOLATION: Mission-critical workloads require Composite SLA validation and Azure Chaos Studio drills.")
    if obs_cfg.get("av_locks_active_db_files", False):
        raise ValueError("VIOLATION: Configure antivirus/FIM exclusions for active database files to prevent lock contention.")
    obs_id = f"obs-chaos-guard-{obs_cfg.get('workload_name', 'core')}"
    ACTIVE_RESOURCES.append({"type": "ObservabilityChaosGuard", "id": obs_id, "endpoint": AZURE_MONITOR_ENDPOINT})
    logging.info("HARDENED: OpenTelemetry PII Masking & Chaos Resilience Guard active -> %s", obs_id)
    return {"status": "ENFORCED", "observability_guard_id": obs_id}

def cleanup_resources():
    cleaned = []
    while ACTIVE_RESOURCES:
        res = ACTIVE_RESOURCES.pop()
        cleaned.append(res["id"])
        logging.info("CLEANUP: Detached %s (%s)", res["type"], res["id"])
    return cleaned
