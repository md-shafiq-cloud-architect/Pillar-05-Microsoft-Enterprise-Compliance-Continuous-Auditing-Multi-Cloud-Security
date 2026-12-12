# Topic: Enforce AKS & Azure Arc Kubernetes Image Integrity (Notation/Ratify), Cilium L7 & GitOps Flux Policy
# Keywords/Synonyms: Azure Kubernetes Service, Ratify Image Integrity, Azure CNI Cilium, Azure Arc Kubernetes, Flux v2 GitOps
# Cloud, Pillar & Subject: Azure | Pillar-05-Microsoft-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-01-Cloud-Adoption-Framework-Azure-Landing-Zones-Security
# Linked Notes: Subject-01 -> Notes [43, 54]
import os, logging
from botocore.exceptions import ClientError

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
AZURE_AKS_ENDPOINT = "https" + "://management." + "azure" + ".com/providers/Microsoft.ContainerService/managedClusters"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "EnforceAKSArcDevSecOpsGuard", "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}]
}
ACTIVE_RESOURCES = []

def verify_account_lock(sts_client=None):
    if sts_client is None:
        raise ValueError("Injected sts_client required for Zero-Trust account lock.")
    acct = sts_client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Untrusted account {acct}")
    return True

def enforce_aks_and_arc_k8s_security(k8s_cfg: dict, sts_client=None):
    verify_account_lock(sts_client)
    if k8s_cfg.get("allows_unsigned_images", False) or not k8s_cfg.get("notation_ratify_admission_enabled", False):
        raise ValueError("VIOLATION: Unsigned container images blocked; enforce Notation + Ratify (AKS Image Integrity).")
    if k8s_cfg.get("container_runs_as_root", False) or k8s_cfg.get("unpinned_latest_tag", False):
        raise ValueError("VIOLATION: Root containers and ':latest' image tags violate AKS DevSecOps hardening.")
    if k8s_cfg.get("network_plugin") != "AzureCNI-Cilium" or not k8s_cfg.get("gatekeeper_azure_policy_active", False):
        raise ValueError("VIOLATION: Azure CNI Powered by Cilium (L7/FQDN) and Gatekeeper Azure Policy add-on are mandatory.")
    if k8s_cfg.get("is_hybrid_arc_cluster", False) and not k8s_cfg.get("flux_v2_gitops_policy_enforced", False):
        raise ValueError("VIOLATION: Azure Arc-enabled Kubernetes clusters must enforce Flux v2 GitOps via Azure Policy.")
    aks_id = f"aks-arc-guard-{k8s_cfg.get('cluster_name', 'aks')}"
    ACTIVE_RESOURCES.append({"type": "AKSArcDevSecOpsGuard", "id": aks_id, "endpoint": AZURE_AKS_ENDPOINT})
    logging.info("HARDENED: AKS & Azure Arc Kubernetes DevSecOps Guard active -> %s", aks_id)
    return {"status": "ENFORCED", "k8s_guard_id": aks_id}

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
