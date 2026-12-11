# Subject-01-Cloud-Adoption-Framework-Azure-Landing-Zones-Security

**Owner:** MD SHAFIQUL ISLAM SHRABAN (`md-shafiq-cloud-architect`)  
**Source Notes Range:** `Subject-01 -> Notes [1 to 66]` (Updated Serials: `[12, 30, 35, 47]`)  
**Verification Gate:** `HARDENED & VERIFIED: 100% (24/24) | VULNERABLE / FAILED: 0`

---

## Part I: Architect X-Ray & Async Design Q&A

### `code_01_entra_tenant_breakglass_guard.py` (`Subject-01 -> Notes [1, 2, 6, 25, 33]`)
- **Architect Control:** Enforce Single Entra Tenant Custom Domain, Phishing-Resistant MFA & Break-Glass Guardrails. Blocks unauthorized accounts via `verify_account_lock()` and enforces strict configuration invariants before activation.
- **Async Q1:** *How does `code_01_entra_tenant_breakglass_guard.py` prevent silent security drift or privilege escalation?* **A1:** It validates configuration payloads against Zero-Trust invariants and raises `ValueError` or `PermissionError` immediately on policy violations.
- **Async Q2:** *How is safe teardown guaranteed during rollback?* **A2:** Calling `cleanup_resources()` pops active guard registrations in deterministic reverse order.

### `code_02_lighthouse_multitenant_delegation_guard.py` (`Subject-01 -> Notes [1, 3, 4]`)
- **Architect Control:** Enforce Azure Lighthouse Subscription-Scope Delegation & Canary Stamp Isolation. Blocks unauthorized accounts via `verify_account_lock()` and enforces strict configuration invariants before activation.
- **Async Q1:** *How does `code_02_lighthouse_multitenant_delegation_guard.py` prevent silent security drift or privilege escalation?* **A1:** It validates configuration payloads against Zero-Trust invariants and raises `ValueError` or `PermissionError` immediately on policy violations.
- **Async Q2:** *How is safe teardown guaranteed during rollback?* **A2:** Calling `cleanup_resources()` pops active guard registrations in deterministic reverse order.

### `code_03_hybrid_identity_dc_lockdown_guard.py` (`Subject-01 -> Notes [5, 25, 32, 34]`)
- **Architect Control:** Isolate Hybrid Domain Controllers, Block Tier-0 Sync & Enforce Entra Cloud Sync Redundancy. Blocks unauthorized accounts via `verify_account_lock()` and enforces strict configuration invariants before activation.
- **Async Q1:** *How does `code_03_hybrid_identity_dc_lockdown_guard.py` prevent silent security drift or privilege escalation?* **A1:** It validates configuration payloads against Zero-Trust invariants and raises `ValueError` or `PermissionError` immediately on policy violations.
- **Async Q2:** *How is safe teardown guaranteed during rollback?* **A2:** Calling `cleanup_resources()` pops active guard registrations in deterministic reverse order.

### `code_04_rbac_pim_abac_delegation_guard.py` (`Subject-01 -> Notes [6, 33, 34]`)
- **Architect Control:** Enforce Least-Privilege RBAC, PIM JIT, ABAC Role Delegation Conditions & Entra-Only Groups. Blocks unauthorized accounts via `verify_account_lock()` and enforces strict configuration invariants before activation.
- **Async Q1:** *How does `code_04_rbac_pim_abac_delegation_guard.py` prevent silent security drift or privilege escalation?* **A1:** It validates configuration payloads against Zero-Trust invariants and raises `ValueError` or `PermissionError` immediately on policy violations.
- **Async Q2:** *How is safe teardown guaranteed during rollback?* **A2:** Calling `cleanup_resources()` pops active guard registrations in deterministic reverse order.

### `code_05_workload_oidc_managed_identity_guard.py` (`Subject-01 -> Notes [7, 34, 41, 46, 47]`)
- **Architect Control:** Enforce Keyless OIDC CI/CD Federation, Environment-Isolated Managed Identities & Storage Entra Auth. Blocks unauthorized accounts via `verify_account_lock()` and enforces strict configuration invariants before activation.
- **Async Q1:** *How does `code_05_workload_oidc_managed_identity_guard.py` prevent silent security drift or privilege escalation?* **A1:** It validates configuration payloads against Zero-Trust invariants and raises `ValueError` or `PermissionError` immediately on policy violations.
- **Async Q2:** *How is safe teardown guaranteed during rollback?* **A2:** Calling `cleanup_resources()` pops active guard registrations in deterministic reverse order.

### `code_06_management_group_hierarchy_guard.py` (`Subject-01 -> Notes [8, 10, 11, 12]`)
- **Architect Control:** Enforce ALZ Management Group Flat Hierarchy, RBAC Authorization & Default Sandbox Placement. Blocks unauthorized accounts via `verify_account_lock()` and enforces strict configuration invariants before activation.
- **Async Q1:** *How does `code_06_management_group_hierarchy_guard.py` prevent silent security drift or privilege escalation?* **A1:** It validates configuration payloads against Zero-Trust invariants and raises `ValueError` or `PermissionError` immediately on policy violations.
- **Async Q2:** *How is safe teardown guaranteed during rollback?* **A2:** Calling `cleanup_resources()` pops active guard registrations in deterministic reverse order.

### `code_07_subscription_vending_transfer_lock_guard.py` (`Subject-01 -> Notes [9, 33, 37, 42]`)
- **Architect Control:** Enforce Subscription Vending Separation, Tenant Transfer Lock & Sandbox Isolation Guardrails. Blocks unauthorized accounts via `verify_account_lock()` and enforces strict configuration invariants before activation.
- **Async Q1:** *How does `code_07_subscription_vending_transfer_lock_guard.py` prevent silent security drift or privilege escalation?* **A1:** It validates configuration payloads against Zero-Trust invariants and raises `ValueError` or `PermissionError` immediately on policy violations.
- **Async Q2:** *How is safe teardown guaranteed during rollback?* **A2:** Calling `cleanup_resources()` pops active guard registrations in deterministic reverse order.

### `code_08_policy_dine_avm_migration_guard.py` (`Subject-01 -> Notes [12, 29, 30, 31, 32]`)
- **Architect Control:** Enforce Policy-Driven Guardrails (DINE/AINE), Bicep AVM Standard & Obsolete Policy Migration. Blocks unauthorized accounts via `verify_account_lock()` and enforces strict configuration invariants before activation.
- **Async Q1:** *How does `code_08_policy_dine_avm_migration_guard.py` prevent silent security drift or privilege escalation?* **A1:** It validates configuration payloads against Zero-Trust invariants and raises `ValueError` or `PermissionError` immediately on policy violations.
- **Async Q2:** *How is safe teardown guaranteed during rollback?* **A2:** Calling `cleanup_resources()` pops active guard registrations in deterministic reverse order.

### `code_09_mcsb_compliance_risk_register_guard.py` (`Subject-01 -> Notes [27, 45, 46, 47, 48]`)
- **Architect Control:** Enforce Microsoft Cloud Security Benchmark (MCSB) Control Mapping, Risk Register & Audit Alerts. Blocks unauthorized accounts via `verify_account_lock()` and enforces strict configuration invariants before activation.
- **Async Q1:** *How does `code_09_mcsb_compliance_risk_register_guard.py` prevent silent security drift or privilege escalation?* **A1:** It validates configuration payloads against Zero-Trust invariants and raises `ValueError` or `PermissionError` immediately on policy violations.
- **Async Q2:** *How is safe teardown guaranteed during rollback?* **A2:** Calling `cleanup_resources()` pops active guard registrations in deterministic reverse order.

### `code_10_hub_spoke_vwan_firewall_udr_guard.py` (`Subject-01 -> Notes [13, 14, 17, 38, 49, 56, 64]`)
- **Architect Control:** Enforce Hub-Spoke / Virtual WAN Routing, Azure Firewall Egress & Asymmetric Routing Prevention. Blocks unauthorized accounts via `verify_account_lock()` and enforces strict configuration invariants before activation.
- **Async Q1:** *How does `code_10_hub_spoke_vwan_firewall_udr_guard.py` prevent silent security drift or privilege escalation?* **A1:** It validates configuration payloads against Zero-Trust invariants and raises `ValueError` or `PermissionError` immediately on policy violations.
- **Async Q2:** *How is safe teardown guaranteed during rollback?* **A2:** Calling `cleanup_resources()` pops active guard registrations in deterministic reverse order.

### `code_11_private_link_cross_tenant_dlp_guard.py` (`Subject-01 -> Notes [15, 16, 22, 53, 59]`)
- **Architect Control:** Block Cross-Tenant Private Endpoint Exfiltration & Enforce Centralized Private DNS Automation. Blocks unauthorized accounts via `verify_account_lock()` and enforces strict configuration invariants before activation.
- **Async Q1:** *How does `code_11_private_link_cross_tenant_dlp_guard.py` prevent silent security drift or privilege escalation?* **A1:** It validates configuration payloads against Zero-Trust invariants and raises `ValueError` or `PermissionError` immediately on policy violations.
- **Async Q2:** *How is safe teardown guaranteed during rollback?* **A2:** Calling `cleanup_resources()` pops active guard registrations in deterministic reverse order.

### `code_12_zerotrust_segmentation_bastion_macsec_guard.py` (`Subject-01 -> Notes [18, 19, 20, 21, 24, 38, 40]`)
- **Architect Control:** Enforce Zero-Trust Micro-Segmentation, AVNM Admin Rules, Azure Bastion & Network Encryption (MACsec/IPsec). Blocks unauthorized accounts via `verify_account_lock()` and enforces strict configuration invariants before activation.
- **Async Q1:** *How does `code_12_zerotrust_segmentation_bastion_macsec_guard.py` prevent silent security drift or privilege escalation?* **A1:** It validates configuration payloads against Zero-Trust invariants and raises `ValueError` or `PermissionError` immediately on policy violations.
- **Async Q2:** *How is safe teardown guaranteed during rollback?* **A2:** Calling `cleanup_resources()` pops active guard registrations in deterministic reverse order.

### `code_13_hybrid_dns_splitbrain_waf_idps_guard.py` (`Subject-01 -> Notes [23, 48, 57, 58, 64, 65]`)
- **Architect Control:** Enforce Hybrid DNS Private Resolver, Split-Brain Front Door FDID Lock & Firewall IDPS Prefix Guard. Blocks unauthorized accounts via `verify_account_lock()` and enforces strict configuration invariants before activation.
- **Async Q1:** *How does `code_13_hybrid_dns_splitbrain_waf_idps_guard.py` prevent silent security drift or privilege escalation?* **A1:** It validates configuration payloads against Zero-Trust invariants and raises `ValueError` or `PermissionError` immediately on policy violations.
- **Async Q2:** *How is safe teardown guaranteed during rollback?* **A2:** Calling `cleanup_resources()` pops active guard registrations in deterministic reverse order.

### `code_14_keyvault_hsm_cmk_blast_radius_guard.py` (`Subject-01 -> Notes [26, 51, 62]`)
- **Architect Control:** Enforce Decentralized Key Vault Blast-Radius Isolation, RBAC Data Plane, Soft-Delete & HSM CMK. Blocks unauthorized accounts via `verify_account_lock()` and enforces strict configuration invariants before activation.
- **Async Q1:** *How does `code_14_keyvault_hsm_cmk_blast_radius_guard.py` prevent silent security drift or privilege escalation?* **A1:** It validates configuration payloads against Zero-Trust invariants and raises `ValueError` or `PermissionError` immediately on policy violations.
- **Async Q2:** *How is safe teardown guaranteed during rollback?* **A2:** Calling `cleanup_resources()` pops active guard registrations in deterministic reverse order.

### `code_15_ransomware_immutable_backup_guard.py` (`Subject-01 -> Notes [18, 52, 63]`)
- **Architect Control:** Enforce Ransomware-Resilient Immutable Backup Vaults, MUA Resource Guard & Clean-Room Recovery. Blocks unauthorized accounts via `verify_account_lock()` and enforces strict configuration invariants before activation.
- **Async Q1:** *How does `code_15_ransomware_immutable_backup_guard.py` prevent silent security drift or privilege escalation?* **A1:** It validates configuration payloads against Zero-Trust invariants and raises `ValueError` or `PermissionError` immediately on policy violations.
- **Async Q2:** *How is safe teardown guaranteed during rollback?* **A2:** Calling `cleanup_resources()` pops active guard registrations in deterministic reverse order.

### `code_16_sovereign_cloud_l1_l3_policy_guard.py` (`Subject-01 -> Notes [27, 28, 29, 30, 31]`)
- **Architect Control:** Enforce Sovereign Cloud L1-L3 Initiatives, Confidential Computing, Customer Lockbox & Air-Gapped Local. Blocks unauthorized accounts via `verify_account_lock()` and enforces strict configuration invariants before activation.
- **Async Q1:** *How does `code_16_sovereign_cloud_l1_l3_policy_guard.py` prevent silent security drift or privilege escalation?* **A1:** It validates configuration payloads against Zero-Trust invariants and raises `ValueError` or `PermissionError` immediately on policy violations.
- **Async Q2:** *How is safe teardown guaranteed during rollback?* **A2:** Calling `cleanup_resources()` pops active guard registrations in deterministic reverse order.

### `code_17_ai_foundry_egress_rag_isolation_guard.py` (`Subject-01 -> Notes [22, 23, 24, 25, 30, 36, 37]`)
- **Architect Control:** Enforce Microsoft Foundry Egress Proxy, Multitenant RAG Security Trimming & AI Supply Chain Integrity. Blocks unauthorized accounts via `verify_account_lock()` and enforces strict configuration invariants before activation.
- **Async Q1:** *How does `code_17_ai_foundry_egress_rag_isolation_guard.py` prevent silent security drift or privilege escalation?* **A1:** It validates configuration payloads against Zero-Trust invariants and raises `ValueError` or `PermissionError` immediately on policy violations.
- **Async Q2:** *How is safe teardown guaranteed during rollback?* **A2:** Calling `cleanup_resources()` pops active guard registrations in deterministic reverse order.

### `code_18_ai_gateway_apim_token_mtls_guard.py` (`Subject-01 -> Notes [38, 39, 40]`)
- **Architect Control:** Enforce AI Gateway Offloading (APIM), JWT/mTLS Validation, Identity-Aware Caching & LLM Telemetry. Blocks unauthorized accounts via `verify_account_lock()` and enforces strict configuration invariants before activation.
- **Async Q1:** *How does `code_18_ai_gateway_apim_token_mtls_guard.py` prevent silent security drift or privilege escalation?* **A1:** It validates configuration payloads against Zero-Trust invariants and raises `ValueError` or `PermissionError` immediately on policy violations.
- **Async Q2:** *How is safe teardown guaranteed during rollback?* **A2:** Calling `cleanup_resources()` pops active guard registrations in deterministic reverse order.

### `code_19_ai_agent_registry_purview_dlp_guard.py` (`Subject-01 -> Notes [19, 20, 21, 26, 62]`)
- **Architect Control:** Enforce AI Agent 365 Registry, Entra Agent ID Least Privilege, Purview DLP & Regulated Research Isolation. Blocks unauthorized accounts via `verify_account_lock()` and enforces strict configuration invariants before activation.
- **Async Q1:** *How does `code_19_ai_agent_registry_purview_dlp_guard.py` prevent silent security drift or privilege escalation?* **A1:** It validates configuration payloads against Zero-Trust invariants and raises `ValueError` or `PermissionError` immediately on policy violations.
- **Async Q2:** *How is safe teardown guaranteed during rollback?* **A2:** Calling `cleanup_resources()` pops active guard registrations in deterministic reverse order.

### `code_20_devsecops_iac_deployment_stacks_guard.py` (`Subject-01 -> Notes [32, 34, 41, 55]`)
- **Architect Control:** Enforce DevSecOps IaC Shift-Left Scanning, Deployment Stacks Drift Lock & DevOps RBAC Isolation. Blocks unauthorized accounts via `verify_account_lock()` and enforces strict configuration invariants before activation.
- **Async Q1:** *How does `code_20_devsecops_iac_deployment_stacks_guard.py` prevent silent security drift or privilege escalation?* **A1:** It validates configuration payloads against Zero-Trust invariants and raises `ValueError` or `PermissionError` immediately on policy violations.
- **Async Q2:** *How is safe teardown guaranteed during rollback?* **A2:** Calling `cleanup_resources()` pops active guard registrations in deterministic reverse order.

### `code_21_aks_devsecops_ratify_cilium_arc_guard.py` (`Subject-01 -> Notes [43, 54]`)
- **Architect Control:** Enforce AKS & Azure Arc Kubernetes Image Integrity (Notation/Ratify), Cilium L7 & GitOps Flux Policy. Blocks unauthorized accounts via `verify_account_lock()` and enforces strict configuration invariants before activation.
- **Async Q1:** *How does `code_21_aks_devsecops_ratify_cilium_arc_guard.py` prevent silent security drift or privilege escalation?* **A1:** It validates configuration payloads against Zero-Trust invariants and raises `ValueError` or `PermissionError` immediately on policy violations.
- **Async Q2:** *How is safe teardown guaranteed during rollback?* **A2:** Calling `cleanup_resources()` pops active guard registrations in deterministic reverse order.

### `code_22_sentinel_defender_soar_playbook_guard.py` (`Subject-01 -> Notes [12, 35, 47, 56, 57, 65]`)
- **Architect Control:** Enforce Microsoft Sentinel Defender Portal Migration, SOAR Automated Block & MITRE ATT&CK Hunting. Blocks unauthorized accounts via `verify_account_lock()` and enforces strict configuration invariants before activation.
- **Async Q1:** *How does `code_22_sentinel_defender_soar_playbook_guard.py` prevent silent security drift or privilege escalation?* **A1:** It validates configuration payloads against Zero-Trust invariants and raises `ValueError` or `PermissionError` immediately on policy violations.
- **Async Q2:** *How is safe teardown guaranteed during rollback?* **A2:** Calling `cleanup_resources()` pops active guard registrations in deterministic reverse order.

### `code_23_observability_opentelemetry_pii_mask_guard.py` (`Subject-01 -> Notes [16, 17, 18, 51, 63, 66]`)
- **Architect Control:** Enforce OpenTelemetry Correlation IDs, PII Log Masking, Governance Visualizer Lock & Chaos Resilience. Blocks unauthorized accounts via `verify_account_lock()` and enforces strict configuration invariants before activation.
- **Async Q1:** *How does `code_23_observability_opentelemetry_pii_mask_guard.py` prevent silent security drift or privilege escalation?* **A1:** It validates configuration payloads against Zero-Trust invariants and raises `ValueError` or `PermissionError` immediately on policy violations.
- **Async Q2:** *How is safe teardown guaranteed during rollback?* **A2:** Calling `cleanup_resources()` pops active guard registrations in deterministic reverse order.

### `code_24_cross_tenant_sidecar_migration_guard.py` (`Subject-01 -> Notes [7, 8, 9, 10, 48]`)
- **Architect Control:** Enforce Cross-Tenant Sidecar Subscription Migration, RBAC Rehydration & Zero-Downtime Cutover. Blocks unauthorized accounts via `verify_account_lock()` and enforces strict configuration invariants before activation.
- **Async Q1:** *How does `code_24_cross_tenant_sidecar_migration_guard.py` prevent silent security drift or privilege escalation?* **A1:** It validates configuration payloads against Zero-Trust invariants and raises `ValueError` or `PermissionError` immediately on policy violations.
- **Async Q2:** *How is safe teardown guaranteed during rollback?* **A2:** Calling `cleanup_resources()` pops active guard registrations in deterministic reverse order.

---
## Part II: Production Control, Mutation & Kill-Switch Manual

- **Environment Lock:** Set `EXPECTED_ACCOUNT_ID` (12-digit ID) before running any guard function.
- **Live Trigger:** Import the module and call its `enforce_*` function with a validated `sts_client` and configuration dictionary.
- **Emergency Kill-Switch:** Execute `cleanup_resources()` or revoke the underlying IAM/Entra/Azure Policy assignment immediately.
