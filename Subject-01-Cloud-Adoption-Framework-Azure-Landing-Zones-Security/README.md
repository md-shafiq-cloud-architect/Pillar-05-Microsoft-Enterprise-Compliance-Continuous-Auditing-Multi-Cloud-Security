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
## Part II: Production Control, Mutation & Kill-Switch Manual (All 24 Codes)

> **Global Pre-Flight:** Export `EXPECTED_ACCOUNT_ID="<12-digit-ID>"` and inject a verified `sts_client` before calling any guard.

### `code_01_entra_tenant_breakglass_guard.py` (`Subject-01 -> Notes [1, 2, 6, 25, 33]`)
- **1. Activation Input:** Pass `tenant_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_tenant_and_breakglass()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `Verified custom domain required; default .onmicrosoft.com alone is non-compliant. | At least 2 cloud-only break-glass emergency accounts are mandatory.`. Adjust threshold flags in `tenant_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_01_entra_tenant_breakglass_guard import enforce_tenant_and_breakglass, cleanup_resources; enforce_tenant_and_breakglass(tenant_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Entra Role, Azure Policy assignment, or Private Endpoint.

### `code_02_lighthouse_multitenant_delegation_guard.py` (`Subject-01 -> Notes [1, 3, 4]`)
- **1. Activation Input:** Pass `delegation_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_lighthouse_delegation()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `Cross-cloud Lighthouse delegation (e.g., Public to Azure Gov) is unsupported. | Azure Lighthouse supports only Subscription or ResourceGroup scopes (not Tenant/MG).`. Adjust threshold flags in `delegation_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_02_lighthouse_multitenant_delegation_guard import enforce_lighthouse_delegation, cleanup_resources; enforce_lighthouse_delegation(delegation_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Entra Role, Azure Policy assignment, or Private Endpoint.

### `code_03_hybrid_identity_dc_lockdown_guard.py` (`Subject-01 -> Notes [5, 25, 32, 34]`)
- **1. Activation Input:** Pass `hybrid_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_hybrid_identity_isolation()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `Domain Controllers must reside exclusively in the dedicated Platform Identity subscription. | On-premises Tier-0 / Domain Admins must NEVER sync to Microsoft Entra ID.`. Adjust threshold flags in `hybrid_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_03_hybrid_identity_dc_lockdown_guard import enforce_hybrid_identity_isolation, cleanup_resources; enforce_hybrid_identity_isolation(hybrid_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Entra Role, Azure Policy assignment, or Private Endpoint.

### `code_04_rbac_pim_abac_delegation_guard.py` (`Subject-01 -> Notes [6, 33, 34]`)
- **1. Activation Input:** Pass `rbac_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_rbac_and_pim()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `Control-plane RBAC must use Entra-Only security groups, never direct user or synced groups. | Subscription Owners must be strictly <= 3 principals.`. Adjust threshold flags in `rbac_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_04_rbac_pim_abac_delegation_guard import enforce_rbac_and_pim, cleanup_resources; enforce_rbac_and_pim(rbac_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Entra Role, Azure Policy assignment, or Private Endpoint.

### `code_05_workload_oidc_managed_identity_guard.py` (`Subject-01 -> Notes [7, 34, 41, 46, 47]`)
- **1. Activation Input:** Pass `workload_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_workload_identity()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `Hardcoded secrets, SAS keys, and Storage Shared Key access must be disabled. | CI/CD pipelines must authenticate via keyless OpenID Connect (OIDC) federation.`. Adjust threshold flags in `workload_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_05_workload_oidc_managed_identity_guard import enforce_workload_identity, cleanup_resources; enforce_workload_identity(workload_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Entra Role, Azure Policy assignment, or Private Endpoint.

### `code_06_management_group_hierarchy_guard.py` (`Subject-01 -> Notes [8, 10, 11, 12]`)
- **1. Activation Input:** Pass `mg_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_management_group_structure()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `Management Group RBAC authorization must be enabled to block unauthorized MG creation. | ALZ Management Group hierarchy must stay flat (<= 4 levels; max Azure limit 6).`. Adjust threshold flags in `mg_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_06_management_group_hierarchy_guard import enforce_management_group_structure, cleanup_resources; enforce_management_group_structure(mg_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Entra Role, Azure Policy assignment, or Private Endpoint.

### `code_07_subscription_vending_transfer_lock_guard.py` (`Subject-01 -> Notes [9, 33, 37, 42]`)
- **1. Activation Input:** Pass `sub_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_subscription_vending()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `Platform responsibilities must be split into 4 separate subscriptions. | Tenant subscription transfer policies must be locked to PermitNoOne.`. Adjust threshold flags in `sub_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_07_subscription_vending_transfer_lock_guard import enforce_subscription_vending, cleanup_resources; enforce_subscription_vending(sub_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Entra Role, Azure Policy assignment, or Private Endpoint.

### `code_08_policy_dine_avm_migration_guard.py` (`Subject-01 -> Notes [12, 29, 30, 31, 32]`)
- **1. Activation Input:** Pass `policy_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_policy_avm_governance()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `Classic ALZ-Bicep is deprecated; Bicep Azure Verified Modules (AVM) are mandatory. | Use Deny effect instead of Modify to prevent silent IaC configuration drift.`. Adjust threshold flags in `policy_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_08_policy_dine_avm_migration_guard import enforce_policy_avm_governance, cleanup_resources; enforce_policy_avm_governance(policy_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Entra Role, Azure Policy assignment, or Private Endpoint.

### `code_09_mcsb_compliance_risk_register_guard.py` (`Subject-01 -> Notes [27, 45, 46, 47, 48]`)
- **1. Activation Input:** Pass `comp_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_mcsb_and_risk_governance()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `MCSB Policy Initiative must be assigned at Intermediate Root Management Group. | Controls unmapped to MCSB (via NIST 800-53/CIS) require a Custom Policy Initiative.`. Adjust threshold flags in `comp_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_09_mcsb_compliance_risk_register_guard import enforce_mcsb_and_risk_governance, cleanup_resources; enforce_mcsb_and_risk_governance(comp_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Entra Role, Azure Policy assignment, or Private Endpoint.

### `code_10_hub_spoke_vwan_firewall_udr_guard.py` (`Subject-01 -> Notes [13, 14, 17, 38, 49, 56, 64]`)
- **1. Activation Input:** Pass `net_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_hub_spoke_and_firewall()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `Default outbound access is retired; use Azure Firewall or NAT Gateway explicitly. | Layer-7 inbound NVAs (Application Gateway) belong in Workload Spokes, never Shared Hub.`. Adjust threshold flags in `net_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_10_hub_spoke_vwan_firewall_udr_guard import enforce_hub_spoke_and_firewall, cleanup_resources; enforce_hub_spoke_and_firewall(net_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Entra Role, Azure Policy assignment, or Private Endpoint.

### `code_11_private_link_cross_tenant_dlp_guard.py` (`Subject-01 -> Notes [15, 16, 22, 53, 59]`)
- **1. Activation Input:** Pass `pl_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_private_link_and_dns()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `Critical PaaS public network access must be Disabled; enforce Private Link. | Unapproved cross-tenant Private Endpoint connection blocked to prevent data exfiltration.`. Adjust threshold flags in `pl_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_11_private_link_cross_tenant_dlp_guard import enforce_private_link_and_dns, cleanup_resources; enforce_private_link_and_dns(pl_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Entra Role, Azure Policy assignment, or Private Endpoint.

### `code_12_zerotrust_segmentation_bastion_macsec_guard.py` (`Subject-01 -> Notes [18, 19, 20, 21, 24, 38, 40]`)
- **1. Activation Input:** Pass `zt_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_zerotrust_network_controls()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `Direct VM Public IPs and inbound Internet RDP/SSH are strictly prohibited; use Azure Bastion. | AVNM Security Admin Rules must be enforced above workload NSGs.`. Adjust threshold flags in `zt_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_12_zerotrust_segmentation_bastion_macsec_guard import enforce_zerotrust_network_controls, cleanup_resources; enforce_zerotrust_network_controls(zt_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Entra Role, Azure Policy assignment, or Private Endpoint.

### `code_13_hybrid_dns_splitbrain_waf_idps_guard.py` (`Subject-01 -> Notes [23, 48, 57, 58, 64, 65]`)
- **1. Activation Input:** Pass `dns_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_hybrid_dns_and_web_zerotrust()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `DNS Private Resolver endpoints require >= /28 subnets and max 1 auto-registration DNS zone per VNet. | Application Gateway WAF must validate unique X-Azure-FDID header to block tenant spoofing.`. Adjust threshold flags in `dns_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_13_hybrid_dns_splitbrain_waf_idps_guard import enforce_hybrid_dns_and_web_zerotrust, cleanup_resources; enforce_hybrid_dns_and_web_zerotrust(dns_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Entra Role, Azure Policy assignment, or Private Endpoint.

### `code_14_keyvault_hsm_cmk_blast_radius_guard.py` (`Subject-01 -> Notes [26, 51, 62]`)
- **1. Activation Input:** Pass `kv_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_keyvault_hsm_security()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `Standard Key Vaults must be decentralized per app/env to minimize blast radius. | Legacy Vault Access Policies are prohibited; enforce Azure RBAC for data-plane control.`. Adjust threshold flags in `kv_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_14_keyvault_hsm_cmk_blast_radius_guard import enforce_keyvault_hsm_security, cleanup_resources; enforce_keyvault_hsm_security(kv_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Entra Role, Azure Policy assignment, or Private Endpoint.

### `code_15_ransomware_immutable_backup_guard.py` (`Subject-01 -> Notes [18, 52, 63]`)
- **1. Activation Input:** Pass `bkp_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_ransomware_backup_architecture()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `Backup Recovery Services Vaults must reside in isolated backup subscriptions. | Vault immutability must be permanently Locked with Soft Delete Always-On.`. Adjust threshold flags in `bkp_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_15_ransomware_immutable_backup_guard import enforce_ransomware_backup_architecture, cleanup_resources; enforce_ransomware_backup_architecture(bkp_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Entra Role, Azure Policy assignment, or Private Endpoint.

### `code_16_sovereign_cloud_l1_l3_policy_guard.py` (`Subject-01 -> Notes [27, 28, 29, 30, 31]`)
- **1. Activation Input:** Pass `sov_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_sovereign_cloud_controls()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `Sovereign L1 (Data Residency/TLS) and L2 (CMK/Managed HSM) initiatives are mandatory. | Confidential/Class-E workloads require L3 Confidential Computing with Attestation Gate.`. Adjust threshold flags in `sov_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_16_sovereign_cloud_l1_l3_policy_guard import enforce_sovereign_cloud_controls, cleanup_resources; enforce_sovereign_cloud_controls(sov_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Entra Role, Azure Policy assignment, or Private Endpoint.

### `code_17_ai_foundry_egress_rag_isolation_guard.py` (`Subject-01 -> Notes [22, 23, 24, 25, 30, 36, 37]`)
- **1. Activation Input:** Pass `ai_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_ai_foundry_and_rag_security()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `Never share Foundry Cosmos DB, AI Search, or Storage across platform/workloads. | Route Foundry Agent Service egress via Azure Firewall 0.0.0.0/0 UDR or Sandbox Egress Proxy.`. Adjust threshold flags in `ai_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_17_ai_foundry_egress_rag_isolation_guard import enforce_ai_foundry_and_rag_security, cleanup_resources; enforce_ai_foundry_and_rag_security(ai_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Entra Role, Azure Policy assignment, or Private Endpoint.

### `code_18_ai_gateway_apim_token_mtls_guard.py` (`Subject-01 -> Notes [38, 39, 40]`)
- **1. Activation Input:** Pass `gw_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_ai_gateway_governance()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `Block direct model exposure and shared backend keys; use APIM Gateway + Managed Identity. | External OIDC clients require validate-jwt policy checking iss, aud, exp, and nbf claims.`. Adjust threshold flags in `gw_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_18_ai_gateway_apim_token_mtls_guard import enforce_ai_gateway_governance, cleanup_resources; enforce_ai_gateway_governance(gw_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Entra Role, Azure Policy assignment, or Private Endpoint.

### `code_19_ai_agent_registry_purview_dlp_guard.py` (`Subject-01 -> Notes [19, 20, 21, 26, 62]`)
- **1. Activation Input:** Pass `agent_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_agent_and_purview_governance()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `Every AI agent must be registered in Agent 365 Registry with least-privilege Entra Agent ID. | High-risk autonomous agent decisions require mandatory Human-in-the-Loop approval.`. Adjust threshold flags in `agent_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_19_ai_agent_registry_purview_dlp_guard import enforce_agent_and_purview_governance, cleanup_resources; enforce_agent_and_purview_governance(agent_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Entra Role, Azure Policy assignment, or Private Endpoint.

### `code_20_devsecops_iac_deployment_stacks_guard.py` (`Subject-01 -> Notes [32, 34, 41, 55]`)
- **1. Activation Input:** Pass `iac_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_devsecops_iac_pipeline()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `4-eyes peer review and non-bypassable branch policies are mandatory on main branches. | GitHub Advanced Security secret push protection and Defender for DevOps scan required.`. Adjust threshold flags in `iac_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_20_devsecops_iac_deployment_stacks_guard import enforce_devsecops_iac_pipeline, cleanup_resources; enforce_devsecops_iac_pipeline(iac_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Entra Role, Azure Policy assignment, or Private Endpoint.

### `code_21_aks_devsecops_ratify_cilium_arc_guard.py` (`Subject-01 -> Notes [43, 54]`)
- **1. Activation Input:** Pass `k8s_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_aks_and_arc_k8s_security()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `Unsigned container images blocked; enforce Notation + Ratify (AKS Image Integrity). | Root containers and ':latest' image tags violate AKS DevSecOps hardening.`. Adjust threshold flags in `k8s_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_21_aks_devsecops_ratify_cilium_arc_guard import enforce_aks_and_arc_k8s_security, cleanup_resources; enforce_aks_and_arc_k8s_security(k8s_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Entra Role, Azure Policy assignment, or Private Endpoint.

### `code_22_sentinel_defender_soar_playbook_guard.py` (`Subject-01 -> Notes [12, 35, 47, 56, 57, 65]`)
- **1. Activation Input:** Pass `sec_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_sentinel_and_soar_posture()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `Sentinel workspaces must onboard to the unified Microsoft Defender portal (Azure portal retirement March 2027). | Automated SOAR Logic App playbook blocking high-risk/Tor Entra logins must be enabled.`. Adjust threshold flags in `sec_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_22_sentinel_defender_soar_playbook_guard import enforce_sentinel_and_soar_posture, cleanup_resources; enforce_sentinel_and_soar_posture(sec_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Entra Role, Azure Policy assignment, or Private Endpoint.

### `code_23_observability_opentelemetry_pii_mask_guard.py` (`Subject-01 -> Notes [16, 17, 18, 51, 63, 66]`)
- **1. Activation Input:** Pass `obs_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_observability_and_chaos_resilience()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `OpenTelemetry UTC/Correlation IDs are mandatory and plaintext PII in logs is strictly forbidden. | Azure Governance Visualizer reports must be locked behind Entra ID Auth + Private Endpoint.`. Adjust threshold flags in `obs_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_23_observability_opentelemetry_pii_mask_guard import enforce_observability_and_chaos_resilience, cleanup_resources; enforce_observability_and_chaos_resilience(obs_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Entra Role, Azure Policy assignment, or Private Endpoint.

### `code_24_cross_tenant_sidecar_migration_guard.py` (`Subject-01 -> Notes [7, 8, 9, 10, 48]`)
- **1. Activation Input:** Pass `mig_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_cross_tenant_migration_safety()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `Never move active production subscriptions directly; use an ephemeral Sidecar subscription. | Delete Managed Identities before cross-tenant/region move and recreate post-migration.`. Adjust threshold flags in `mig_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_24_cross_tenant_sidecar_migration_guard import enforce_cross_tenant_migration_safety, cleanup_resources; enforce_cross_tenant_migration_safety(mig_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Entra Role, Azure Policy assignment, or Private Endpoint.
