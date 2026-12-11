# Subject-02-Microsoft-Cloud-Security-Benchmark

**Owner:** MD SHAFIQUL ISLAM SHRABAN (`md-shafiq-cloud-architect`)  
**Source Notes Range:** `Subject-02 -> Notes [1 to 14]` (MCSB v2 — 82 Controls across 12 Domains + CIS v8.1 Crosswalk)  
**Verification Gate:** `HARDENED & VERIFIED: 100% (24/24) | VULNERABLE / FAILED: 0`

---

## Part I: Architect X-Ray & Async Design Q&A

### `code_01_mcsb_ns_segmentation_nsp_firewall_guard.py` (`Subject-02 -> Notes [1, 14]`)
- **Architect Control:** Enforce MCSB v2 NS-1..NS-3 Network Segmentation, VNet Flow Logs v2, NSP & Edge Firewall TLS Inspection. Blocks unauthorized accounts via `verify_account_lock()` and enforces MCSB v2 baseline invariants.
- **Async Q1:** *How does `code_01_mcsb_ns_segmentation_nsp_firewall_guard.py` enforce compliance without silent drift?* **A1:** It validates configuration payloads against strict MCSB v2 thresholds and raises `ValueError` or `PermissionError` immediately.
- **Async Q2:** *How is deterministic rollback handled?* **A2:** Calling `cleanup_resources()` pops active guard states in reverse order.

### `code_02_mcsb_ns_idps_ddos_waf_dns_guard.py` (`Subject-02 -> Notes [1, 14]`)
- **Architect Control:** Enforce MCSB v2 NS-4..NS-10 IDPS Alert-Deny, DDoS, WAF CRS 3.2, AVNM, TLS 1.2+ & Dangling DNS Protection. Blocks unauthorized accounts via `verify_account_lock()` and enforces MCSB v2 baseline invariants.
- **Async Q1:** *How does `code_02_mcsb_ns_idps_ddos_waf_dns_guard.py` enforce compliance without silent drift?* **A1:** It validates configuration payloads against strict MCSB v2 thresholds and raises `ValueError` or `PermissionError` immediately.
- **Async Q2:** *How is deterministic rollback handled?* **A2:** Calling `cleanup_resources()` pops active guard states in reverse order.

### `code_03_mcsb_im_central_entra_managed_id_mtls_guard.py` (`Subject-02 -> Notes [2, 14]`)
- **Architect Control:** Enforce MCSB v2 IM-1..IM-4 Centralized Entra ID, Passwordless Admin, Managed Identity & mTLS OCSP. Blocks unauthorized accounts via `verify_account_lock()` and enforces MCSB v2 baseline invariants.
- **Async Q1:** *How does `code_03_mcsb_im_central_entra_managed_id_mtls_guard.py` enforce compliance without silent drift?* **A1:** It validates configuration payloads against strict MCSB v2 thresholds and raises `ValueError` or `PermissionError` immediately.
- **Async Q2:** *How is deterministic rollback handled?* **A2:** Calling `cleanup_resources()` pops active guard states in reverse order.

### `code_04_mcsb_im_sso_passkey_cae_secret_scan_guard.py` (`Subject-02 -> Notes [2, 14]`)
- **Architect Control:** Enforce MCSB v2 IM-5..IM-8 SSO, Passkeys/CBA, Conditional Access CAE & Push-Protection Secret Scanning. Blocks unauthorized accounts via `verify_account_lock()` and enforces MCSB v2 baseline invariants.
- **Async Q1:** *How does `code_04_mcsb_im_sso_passkey_cae_secret_scan_guard.py` enforce compliance without silent drift?* **A1:** It validates configuration payloads against strict MCSB v2 thresholds and raises `ValueError` or `PermissionError` immediately.
- **Async Q2:** *How is deterministic rollback handled?* **A2:** Calling `cleanup_resources()` pops active guard states in reverse order.

### `code_05_mcsb_pa_pim_jit_ciem_access_review_guard.py` (`Subject-02 -> Notes [3, 14]`)
- **Architect Control:** Enforce MCSB v2 PA-1..PA-4 Admin Role Limits, PIM 1-8h JIT, CIEM Right-Sizing & Access Reviews. Blocks unauthorized accounts via `verify_account_lock()` and enforces MCSB v2 baseline invariants.
- **Async Q1:** *How does `code_05_mcsb_pa_pim_jit_ciem_access_review_guard.py` enforce compliance without silent drift?* **A1:** It validates configuration payloads against strict MCSB v2 thresholds and raises `ValueError` or `PermissionError` immediately.
- **Async Q2:** *How is deterministic rollback handled?* **A2:** Calling `cleanup_resources()` pops active guard states in reverse order.

### `code_06_mcsb_pa_breakglass_paw_customer_lockbox_guard.py` (`Subject-02 -> Notes [3, 14]`)
- **Architect Control:** Enforce MCSB v2 PA-5..PA-8 Dual-Control Break-Glass, Hardened PAWs & Azure Customer Lockbox. Blocks unauthorized accounts via `verify_account_lock()` and enforces MCSB v2 baseline invariants.
- **Async Q1:** *How does `code_06_mcsb_pa_breakglass_paw_customer_lockbox_guard.py` enforce compliance without silent drift?* **A1:** It validates configuration payloads against strict MCSB v2 thresholds and raises `ValueError` or `PermissionError` immediately.
- **Async Q2:** *How is deterministic rollback handled?* **A2:** Calling `cleanup_resources()` pops active guard states in reverse order.

### `code_07_mcsb_dp_purview_rms_tls13_confidential_vm_guard.py` (`Subject-02 -> Notes [4, 14]`)
- **Architect Control:** Enforce MCSB v2 DP-1..DP-4 Purview Classification, Azure RMS, TLS 1.2/1.3 & Confidential VM Encryption. Blocks unauthorized accounts via `verify_account_lock()` and enforces MCSB v2 baseline invariants.
- **Async Q1:** *How does `code_07_mcsb_dp_purview_rms_tls13_confidential_vm_guard.py` enforce compliance without silent drift?* **A1:** It validates configuration payloads against strict MCSB v2 thresholds and raises `ValueError` or `PermissionError` immediately.
- **Async Q2:** *How is deterministic rollback handled?* **A2:** Calling `cleanup_resources()` pops active guard states in reverse order.

### `code_08_mcsb_dp_cmk_hsm_cert_vault_guard.py` (`Subject-02 -> Notes [4, 14]`)
- **Architect Control:** Enforce MCSB v2 DP-5..DP-8 CMK/BYOK, FIPS 140-3 Managed HSM, SAN Auto-Renew & Soft-Delete/Purge Lock. Blocks unauthorized accounts via `verify_account_lock()` and enforces MCSB v2 baseline invariants.
- **Async Q1:** *How does `code_08_mcsb_dp_cmk_hsm_cert_vault_guard.py` enforce compliance without silent drift?* **A1:** It validates configuration payloads against strict MCSB v2 thresholds and raises `ValueError` or `PermissionError` immediately.
- **Async Q2:** *How is deterministic rollback handled?* **A2:** Calling `cleanup_resources()` pops active guard states in reverse order.

### `code_09_mcsb_am_inventory_arc_approved_services_guard.py` (`Subject-02 -> Notes [5, 14]`)
- **Architect Control:** Enforce MCSB v2 AM-1..AM-2 Resource Graph/Arc Asset Inventory, Mandatory Tags & Approved-Only Service Policy. Blocks unauthorized accounts via `verify_account_lock()` and enforces MCSB v2 baseline invariants.
- **Async Q1:** *How does `code_09_mcsb_am_inventory_arc_approved_services_guard.py` enforce compliance without silent drift?* **A1:** It validates configuration payloads against strict MCSB v2 thresholds and raises `ValueError` or `PermissionError` immediately.
- **Async Q2:** *How is deterministic rollback handled?* **A2:** Calling `cleanup_resources()` pops active guard states in reverse order.

### `code_10_mcsb_am_lifecycle_locks_wdac_lolbin_guard.py` (`Subject-02 -> Notes [5, 14]`)
- **Architect Control:** Enforce MCSB v2 AM-3..AM-5 Deployment Stacks Lifecycle, ARM Conditional Access, WDAC & LOLBin Restrictions. Blocks unauthorized accounts via `verify_account_lock()` and enforces MCSB v2 baseline invariants.
- **Async Q1:** *How does `code_10_mcsb_am_lifecycle_locks_wdac_lolbin_guard.py` enforce compliance without silent drift?* **A1:** It validates configuration payloads against strict MCSB v2 thresholds and raises `ValueError` or `PermissionError` immediately.
- **Async Q2:** *How is deterministic rollback handled?* **A2:** Calling `cleanup_resources()` pops active guard states in reverse order.

### `code_11_mcsb_lt_defender_xdr_three_tier_logging_guard.py` (`Subject-02 -> Notes [6, 14]`)
- **Architect Control:** Enforce MCSB v2 LT-1..LT-3 Defender XDR Detection, Entra ID Protection & Three-Tier Diagnostic Logging. Blocks unauthorized accounts via `verify_account_lock()` and enforces MCSB v2 baseline invariants.
- **Async Q1:** *How does `code_11_mcsb_lt_defender_xdr_three_tier_logging_guard.py` enforce compliance without silent drift?* **A1:** It validates configuration payloads against strict MCSB v2 thresholds and raises `ValueError` or `PermissionError` immediately.
- **Async Q2:** *How is deterministic rollback handled?* **A2:** Calling `cleanup_resources()` pops active guard states in reverse order.

### `code_12_mcsb_lt_vnet_flow_sentinel_worm_ntp_guard.py` (`Subject-02 -> Notes [6, 14]`)
- **Architect Control:** Enforce MCSB v2 LT-4..LT-7 VNet Flow Logs v2, Sentinel SIEM, WORM Tiered Retention & NTP Drift Lock. Blocks unauthorized accounts via `verify_account_lock()` and enforces MCSB v2 baseline invariants.
- **Async Q1:** *How does `code_12_mcsb_lt_vnet_flow_sentinel_worm_ntp_guard.py` enforce compliance without silent drift?* **A1:** It validates configuration payloads against strict MCSB v2 thresholds and raises `ValueError` or `PermissionError` immediately.
- **Async Q2:** *How is deterministic rollback handled?* **A2:** Calling `cleanup_resources()` pops active guard states in reverse order.

### `code_13_mcsb_ir_plan_notification_xdr_incidents_guard.py` (`Subject-02 -> Notes [7, 14]`)
- **Architect Control:** Enforce MCSB v2 IR-1..IR-3 Azure Incident Response Plan, 24/7 Security Contacts & XDR Alert Enrichment. Blocks unauthorized accounts via `verify_account_lock()` and enforces MCSB v2 baseline invariants.
- **Async Q1:** *How does `code_13_mcsb_ir_plan_notification_xdr_incidents_guard.py` enforce compliance without silent drift?* **A1:** It validates configuration payloads against strict MCSB v2 thresholds and raises `ValueError` or `PermissionError` immediately.
- **Async Q2:** *How is deterministic rollback handled?* **A2:** Calling `cleanup_resources()` pops active guard states in reverse order.

### `code_14_mcsb_ir_forensic_containment_rca_retention_guard.py` (`Subject-02 -> Notes [8, 14]`)
- **Architect Control:** Enforce MCSB v2 IR-4..IR-7 Forensic Chain-of-Custody, Automated Containment, 72h RCA & Legal Hold. Blocks unauthorized accounts via `verify_account_lock()` and enforces MCSB v2 baseline invariants.
- **Async Q1:** *How does `code_14_mcsb_ir_forensic_containment_rca_retention_guard.py` enforce compliance without silent drift?* **A1:** It validates configuration payloads against strict MCSB v2 thresholds and raises `ValueError` or `PermissionError` immediately.
- **Async Q2:** *How is deterministic rollback handled?* **A2:** Calling `cleanup_resources()` pops active guard states in reverse order.

### `code_15_mcsb_pv_secure_baselines_drift_golden_image_guard.py` (`Subject-02 -> Notes [9, 14]`)
- **Architect Control:** Enforce MCSB v2 PV-1..PV-4 CIS Golden Images, Bicep Baselines, ACR Trivy Quarantine & 5-Min Drift Revert. Blocks unauthorized accounts via `verify_account_lock()` and enforces MCSB v2 baseline invariants.
- **Async Q1:** *How does `code_15_mcsb_pv_secure_baselines_drift_golden_image_guard.py` enforce compliance without silent drift?* **A1:** It validates configuration payloads against strict MCSB v2 thresholds and raises `ValueError` or `PermissionError` immediately.
- **Async Q2:** *How is deterministic rollback handled?* **A2:** Calling `cleanup_resources()` pops active guard states in reverse order.

### `code_16_mcsb_pv_epss_update_hotpatch_redteam_guard.py` (`Subject-02 -> Notes [9, 14]`)
- **Architect Control:** Enforce MCSB v2 PV-5..PV-7 EPSS Vulnerability Prioritization, Hotpatching & Red/Purple Team Drills. Blocks unauthorized accounts via `verify_account_lock()` and enforces MCSB v2 baseline invariants.
- **Async Q1:** *How does `code_16_mcsb_pv_epss_update_hotpatch_redteam_guard.py` enforce compliance without silent drift?* **A1:** It validates configuration payloads against strict MCSB v2 thresholds and raises `ValueError` or `PermissionError` immediately.
- **Async Q2:** *How is deterministic rollback handled?* **A2:** Calling `cleanup_resources()` pops active guard states in reverse order.

### `code_17_mcsb_es_edr_xdr_tamper_asr_lsass_guard.py` (`Subject-02 -> Notes [10, 14]`)
- **Architect Control:** Enforce MCSB v2 ES-1..ES-3 Defender EDR/XDR, Tamper Protection, ASR Rules, LSASS & 2-Hr Signature Updates. Blocks unauthorized accounts via `verify_account_lock()` and enforces MCSB v2 baseline invariants.
- **Async Q1:** *How does `code_17_mcsb_es_edr_xdr_tamper_asr_lsass_guard.py` enforce compliance without silent drift?* **A1:** It validates configuration payloads against strict MCSB v2 thresholds and raises `ValueError` or `PermissionError` immediately.
- **Async Q2:** *How is deterministic rollback handled?* **A2:** Calling `cleanup_resources()` pops active guard states in reverse order.

### `code_18_mcsb_br_automated_policy_immutable_mua_guard.py` (`Subject-02 -> Notes [11, 14]`)
- **Architect Control:** Enforce MCSB v2 BR-1..BR-2 Policy-Driven Automated Backups, CMK Encryption, Immutable Vaults & MUA. Blocks unauthorized accounts via `verify_account_lock()` and enforces MCSB v2 baseline invariants.
- **Async Q1:** *How does `code_18_mcsb_br_automated_policy_immutable_mua_guard.py` enforce compliance without silent drift?* **A1:** It validates configuration payloads against strict MCSB v2 thresholds and raises `ValueError` or `PermissionError` immediately.
- **Async Q2:** *How is deterministic rollback handled?* **A2:** Calling `cleanup_resources()` pops active guard states in reverse order.

### `code_19_mcsb_br_backup_monitoring_quarterly_dr_drill_guard.py` (`Subject-02 -> Notes [11, 14]`)
- **Architect Control:** Enforce MCSB v2 BR-3..BR-4 Azure Backup Center Monitoring, Non-Prod Restore & Site Recovery DR Drills. Blocks unauthorized accounts via `verify_account_lock()` and enforces MCSB v2 baseline invariants.
- **Async Q1:** *How does `code_19_mcsb_br_backup_monitoring_quarterly_dr_drill_guard.py` enforce compliance without silent drift?* **A1:** It validates configuration payloads against strict MCSB v2 thresholds and raises `ValueError` or `PermissionError` immediately.
- **Async Q2:** *How is deterministic rollback handled?* **A2:** Calling `cleanup_resources()` pops active guard states in reverse order.

### `code_20_mcsb_ds_stride_sbom_oidc_sast_pipeline_guard.py` (`Subject-02 -> Notes [12, 14]`)
- **Architect Control:** Enforce MCSB v2 DS-1..DS-4 STRIDE Threat Modeling, SPDX/CycloneDX SBOM, Keyless Pipeline & CodeQL SAST. Blocks unauthorized accounts via `verify_account_lock()` and enforces MCSB v2 baseline invariants.
- **Async Q1:** *How does `code_20_mcsb_ds_stride_sbom_oidc_sast_pipeline_guard.py` enforce compliance without silent drift?* **A1:** It validates configuration payloads against strict MCSB v2 thresholds and raises `ValueError` or `PermissionError` immediately.
- **Async Q2:** *How is deterministic rollback handled?* **A2:** Calling `cleanup_resources()` pops active guard states in reverse order.

### `code_21_mcsb_ds_dast_zap_signed_acr_audit_stream_guard.py` (`Subject-02 -> Notes [12, 14]`)
- **Architect Control:** Enforce MCSB v2 DS-5..DS-7 Pre-Prod OWASP ZAP DAST, Signed Multi-Stage ACR Images & DevOps Audit SIEM. Blocks unauthorized accounts via `verify_account_lock()` and enforces MCSB v2 baseline invariants.
- **Async Q1:** *How does `code_21_mcsb_ds_dast_zap_signed_acr_audit_stream_guard.py` enforce compliance without silent drift?* **A1:** It validates configuration payloads against strict MCSB v2 thresholds and raises `ValueError` or `PermissionError` immediately.
- **Async Q2:** *How is deterministic rollback handled?* **A2:** Calling `cleanup_resources()` pops active guard states in reverse order.

### `code_22_mcsb_ai_model_registry_prompt_shield_metaprompt_guard.py` (`Subject-02 -> Notes [13, 14]`)
- **Architect Control:** Enforce MCSB v2 AI-1..AI-3 Approved Model Registry, Multi-Layer Prompt Shields & Spotlighting Meta-Prompts. Blocks unauthorized accounts via `verify_account_lock()` and enforces MCSB v2 baseline invariants.
- **Async Q1:** *How does `code_22_mcsb_ai_model_registry_prompt_shield_metaprompt_guard.py` enforce compliance without silent drift?* **A1:** It validates configuration payloads against strict MCSB v2 thresholds and raises `ValueError` or `PermissionError` immediately.
- **Async Q2:** *How is deterministic rollback handled?* **A2:** Calling `cleanup_resources()` pops active guard states in reverse order.

### `code_23_mcsb_ai_agent_hitl_defender_pyrit_redteam_guard.py` (`Subject-02 -> Notes [13, 14]`)
- **Architect Control:** Enforce MCSB v2 AI-4..AI-7 Agent Capability Manifest, HITL, Defender AI Threat Protection & PyRIT Red Team. Blocks unauthorized accounts via `verify_account_lock()` and enforces MCSB v2 baseline invariants.
- **Async Q1:** *How does `code_23_mcsb_ai_agent_hitl_defender_pyrit_redteam_guard.py` enforce compliance without silent drift?* **A1:** It validates configuration payloads against strict MCSB v2 thresholds and raises `ValueError` or `PermissionError` immediately.
- **Async Q2:** *How is deterministic rollback handled?* **A2:** Calling `cleanup_resources()` pops active guard states in reverse order.

### `code_24_mcsb_cis_v81_crosswalk_defender_portal_guard.py` (`Subject-02 -> Notes [14]`)
- **Architect Control:** Enforce MCSB v2 (82 Controls) to CIS Controls v8.1 Crosswalk, DP-6..DP-8 Custom Checks & Defender Portal Audit. Blocks unauthorized accounts via `verify_account_lock()` and enforces MCSB v2 baseline invariants.
- **Async Q1:** *How does `code_24_mcsb_cis_v81_crosswalk_defender_portal_guard.py` enforce compliance without silent drift?* **A1:** It validates configuration payloads against strict MCSB v2 thresholds and raises `ValueError` or `PermissionError` immediately.
- **Async Q2:** *How is deterministic rollback handled?* **A2:** Calling `cleanup_resources()` pops active guard states in reverse order.

---

## Part II: Production Control, Mutation & Kill-Switch Manual (All 24 Codes)

> **Global Pre-Flight:** Export `EXPECTED_ACCOUNT_ID="<12-digit-ID>"` and inject a verified `sts_client` before calling any guard.

### `code_01_mcsb_ns_segmentation_nsp_firewall_guard.py` (`Subject-02 -> Notes [1, 14]`)
- **1. Activation Input:** Pass `ns_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_mcsb_network_boundaries()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `[NS-1.2]: NSG flow logs are retiring; enforce VNet Flow Logs v2 + Traffic Analytics. | [NS-2.1/NS-2.4]: PaaS resources require Private Link and Network Security Perimeter in Enforced mode.`. Adjust threshold flags in `ns_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_01_mcsb_ns_segmentation_nsp_firewall_guard import enforce_mcsb_network_boundaries, cleanup_resources; enforce_mcsb_network_boundaries(ns_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Defender, Entra, or Azure Policy assignment.

### `code_02_mcsb_ns_idps_ddos_waf_dns_guard.py` (`Subject-02 -> Notes [1, 14]`)
- **1. Activation Input:** Pass `edge_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_mcsb_edge_and_dns_security()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `[NS-4.1/NS-5.1]: Azure Firewall Premium IDPS (AlertAndDeny) and DDoS Protection are required. | [NS-6.1]: Azure WAF must run in Prevention mode with OWASP CRS 3.2 + Bot Manager.`. Adjust threshold flags in `edge_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_02_mcsb_ns_idps_ddos_waf_dns_guard import enforce_mcsb_edge_and_dns_security, cleanup_resources; enforce_mcsb_edge_and_dns_security(edge_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Defender, Entra, or Azure Policy assignment.

### `code_03_mcsb_im_central_entra_managed_id_mtls_guard.py` (`Subject-02 -> Notes [2, 14]`)
- **1. Activation Input:** Pass `im_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_mcsb_identity_foundation()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `[IM-2.1]: Keep Global Admins strictly between 2-4 and block unverified user OAuth consent. | [IM-3.1/IM-3.2]: Replace hardcoded secrets with Managed Identities or X.509 Service Principals.`. Adjust threshold flags in `im_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_03_mcsb_im_central_entra_managed_id_mtls_guard import enforce_mcsb_identity_foundation, cleanup_resources; enforce_mcsb_identity_foundation(im_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Defender, Entra, or Azure Policy assignment.

### `code_04_mcsb_im_sso_passkey_cae_secret_scan_guard.py` (`Subject-02 -> Notes [2, 14]`)
- **1. Activation Input:** Pass `auth_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_mcsb_sso_cae_and_secret_hygiene()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `[IM-5.1/IM-6.1]: Enforce centralized SAML/OIDC SSO and block legacy POP3/IMAP/SMTP AUTH. | [IM-6.1/IM-7.1]: Require FIDO2/Passkey/CBA Authentication Strength and 15-min CAE revocation.`. Adjust threshold flags in `auth_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_04_mcsb_im_sso_passkey_cae_secret_scan_guard import enforce_mcsb_sso_cae_and_secret_hygiene, cleanup_resources; enforce_mcsb_sso_cae_and_secret_hygiene(auth_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Defender, Entra, or Azure Policy assignment.

### `code_05_mcsb_pa_pim_jit_ciem_access_review_guard.py` (`Subject-02 -> Notes [3, 14]`)
- **1. Activation Input:** Pass `pa_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_mcsb_pim_and_entitlements()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `[PA-1.2/PA-2.1]: Eliminate standing Owner/Contributor access; scope RBAC to Resource Groups. | [PA-2.1]: PIM JIT activation must be time-bound (1-8 hours) with MFA and approval workflow.`. Adjust threshold flags in `pa_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_05_mcsb_pa_pim_jit_ciem_access_review_guard import enforce_mcsb_pim_and_entitlements, cleanup_resources; enforce_mcsb_pim_and_entitlements(pa_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Defender, Entra, or Azure Policy assignment.

### `code_06_mcsb_pa_breakglass_paw_customer_lockbox_guard.py` (`Subject-02 -> Notes [3, 14]`)
- **1. Activation Input:** Pass `paw_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_mcsb_paw_and_customer_lockbox()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `[PA-5.1]: Break-glass accounts require dual-control custody, Sev-0 login alerts, and <=90d rotation. | [PA-6.1]: Admin operations require hardened PAWs with Intune, BitLocker, WDAC, and Defender EDR.`. Adjust threshold flags in `paw_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_06_mcsb_pa_breakglass_paw_customer_lockbox_guard import enforce_mcsb_paw_and_customer_lockbox, cleanup_resources; enforce_mcsb_paw_and_customer_lockbox(paw_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Defender, Entra, or Azure Policy assignment.

### `code_07_mcsb_dp_purview_rms_tls13_confidential_vm_guard.py` (`Subject-02 -> Notes [4, 14]`)
- **1. Activation Input:** Pass `dp_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_mcsb_data_classification_and_encryption()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `[DP-1.1/DP-2.1]: Enable Purview Data Map, Azure RMS persistent encryption, and Defender for Data. | [DP-3.1/DP-3.2]: Enforce TLS 1.2/1.3 end-to-end and disable plaintext FTP.`. Adjust threshold flags in `dp_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_07_mcsb_dp_purview_rms_tls13_confidential_vm_guard import enforce_mcsb_data_classification_and_encryption, cleanup_resources; enforce_mcsb_data_classification_and_encryption(dp_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Defender, Entra, or Azure Policy assignment.

### `code_08_mcsb_dp_cmk_hsm_cert_vault_guard.py` (`Subject-02 -> Notes [4, 14]`)
- **1. Activation Input:** Pass `kv_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_mcsb_keys_and_certificates()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `[DP-5.1/DP-6.3]: Enforce CMK KEK/DEK 90-day rotation and Crypto Officer/User separation. | [DP-7.1/DP-7.2]: Block wildcard certs; enforce SAN certs (<=397d) with 80% auto-renewal.`. Adjust threshold flags in `kv_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_08_mcsb_dp_cmk_hsm_cert_vault_guard import enforce_mcsb_keys_and_certificates, cleanup_resources; enforce_mcsb_keys_and_certificates(kv_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Defender, Entra, or Azure Policy assignment.

### `code_09_mcsb_am_inventory_arc_approved_services_guard.py` (`Subject-02 -> Notes [5, 14]`)
- **1. Activation Input:** Pass `am_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_mcsb_asset_inventory_and_approval()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `[AM-1.2]: Azure Policy must enforce Criticality, DataClassification, Environment, and CostCenter tags. | [AM-1.2/AM-2.1]: Enable Azure Arc/multicloud inventory and Deny unapproved/preview services.`. Adjust threshold flags in `am_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_09_mcsb_am_inventory_arc_approved_services_guard import enforce_mcsb_asset_inventory_and_approval, cleanup_resources; enforce_mcsb_asset_inventory_and_approval(am_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Defender, Entra, or Azure Policy assignment.

### `code_10_mcsb_am_lifecycle_locks_wdac_lolbin_guard.py` (`Subject-02 -> Notes [5, 14]`)
- **1. Activation Input:** Pass `life_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_mcsb_asset_lifecycle_and_vm_apps()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `[AM-3.1/AM-4.3]: Enforce Deployment Stacks deny settings and CannotDelete/ReadOnly Resource Locks. | [AM-4.2]: Azure Resource Manager access requires Conditional Access MFA + compliant PAW.`. Adjust threshold flags in `life_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_10_mcsb_am_lifecycle_locks_wdac_lolbin_guard import enforce_mcsb_asset_lifecycle_and_vm_apps, cleanup_resources; enforce_mcsb_asset_lifecycle_and_vm_apps(life_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Defender, Entra, or Azure Policy assignment.

### `code_11_mcsb_lt_defender_xdr_three_tier_logging_guard.py` (`Subject-02 -> Notes [6, 14]`)
- **1. Activation Input:** Pass `lt_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_mcsb_threat_detection_and_logging()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `[LT-1.1/LT-2.2]: Enable Defender for Cloud, Defender XDR, Entra ID Protection, and MDI. | [LT-3.1]: Export Azure Activity Logs and Entra Sign-In/Audit logs beyond 30-day default.`. Adjust threshold flags in `lt_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_11_mcsb_lt_defender_xdr_three_tier_logging_guard import enforce_mcsb_threat_detection_and_logging, cleanup_resources; enforce_mcsb_threat_detection_and_logging(lt_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Defender, Entra, or Azure Policy assignment.

### `code_12_mcsb_lt_vnet_flow_sentinel_worm_ntp_guard.py` (`Subject-02 -> Notes [6, 14]`)
- **1. Activation Input:** Pass `siem_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_mcsb_network_logs_retention_and_ntp()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `[LT-4.1]: Replace retiring NSG flow logs with VNet Flow Logs v2 + Firewall/WAF/DNS query logs. | [LT-5.1/LT-5.2]: Centralize logs into Log Analytics + Microsoft Sentinel + Security Copilot.`. Adjust threshold flags in `siem_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_12_mcsb_lt_vnet_flow_sentinel_worm_ntp_guard import enforce_mcsb_network_logs_retention_and_ntp, cleanup_resources; enforce_mcsb_network_logs_retention_and_ntp(siem_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Defender, Entra, or Azure Policy assignment.

### `code_13_mcsb_ir_plan_notification_xdr_incidents_guard.py` (`Subject-02 -> Notes [7, 14]`)
- **1. Activation Input:** Pass `ir_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_mcsb_ir_prep_and_detection()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `[IR-1.1/IR-1.2]: Maintain Azure Shared-Responsibility IR plan and regular simulation drills. | [IR-2.1/IR-2.2]: Configure 24/7 Defender security contacts and Logic Apps/Sentinel regulatory escalation.`. Adjust threshold flags in `ir_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_13_mcsb_ir_plan_notification_xdr_incidents_guard import enforce_mcsb_ir_prep_and_detection, cleanup_resources; enforce_mcsb_ir_prep_and_detection(ir_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Defender, Entra, or Azure Policy assignment.

### `code_14_mcsb_ir_forensic_containment_rca_retention_guard.py` (`Subject-02 -> Notes [8, 14]`)
- **1. Activation Input:** Pass `forensic_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_mcsb_ir_forensics_and_containment()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `[IR-4.2]: Automated VM snapshot, packet capture, and SHA-256 Chain of Custody are mandatory. | [IR-5.2/IR-6.2]: Enforce automated risk scoring and SOAR NSG/Entra containment playbooks.`. Adjust threshold flags in `forensic_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_14_mcsb_ir_forensic_containment_rca_retention_guard import enforce_mcsb_ir_forensics_and_containment, cleanup_resources; enforce_mcsb_ir_forensics_and_containment(forensic_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Defender, Entra, or Azure Policy assignment.

### `code_15_mcsb_pv_secure_baselines_drift_golden_image_guard.py` (`Subject-02 -> Notes [9, 14]`)
- **1. Activation Input:** Pass `pv_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_mcsb_posture_and_compute_baselines()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `[PV-1.1/PV-3.1]: Enforce Bicep/Policy baselines and CIS Golden Images with Secure Boot + vTPM. | [PV-3.1/PV-4.1]: Enable ACR Trivy vulnerability quarantine and AKS Gatekeeper v3 OPA policies.`. Adjust threshold flags in `pv_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_15_mcsb_pv_secure_baselines_drift_golden_image_guard import enforce_mcsb_posture_and_compute_baselines, cleanup_resources; enforce_mcsb_posture_and_compute_baselines(pv_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Defender, Entra, or Azure Policy assignment.

### `code_16_mcsb_pv_epss_update_hotpatch_redteam_guard.py` (`Subject-02 -> Notes [9, 14]`)
- **1. Activation Input:** Pass `vuln_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_mcsb_vulnerability_and_redteam()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `[PV-5.1]: Enable agentless Qualys/Trivy/SQL scanners with EPSS & Exposure Management. | [PV-6.1]: CISA KEV / EPSS > 0.7 CVEs require emergency Azure Update Manager patch or WAF/JIT shield.`. Adjust threshold flags in `vuln_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_16_mcsb_pv_epss_update_hotpatch_redteam_guard import enforce_mcsb_vulnerability_and_redteam, cleanup_resources; enforce_mcsb_vulnerability_and_redteam(vuln_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Defender, Entra, or Azure Policy assignment.

### `code_17_mcsb_es_edr_xdr_tamper_asr_lsass_guard.py` (`Subject-02 -> Notes [10, 14]`)
- **1. Activation Input:** Pass `es_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_mcsb_endpoint_protection()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `[ES-1.1/ES-1.3]: Deploy Defender for Endpoint EDR integrated with XDR & Sentinel auto-isolation. | [ES-2.1/ES-2.2]: Enable Tamper Protection, ASR rules, Controlled Folder Access, and LSASS protection.`. Adjust threshold flags in `es_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_17_mcsb_es_edr_xdr_tamper_asr_lsass_guard import enforce_mcsb_endpoint_protection, cleanup_resources; enforce_mcsb_endpoint_protection(es_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Defender, Entra, or Azure Policy assignment.

### `code_18_mcsb_br_automated_policy_immutable_mua_guard.py` (`Subject-02 -> Notes [11, 14]`)
- **1. Activation Input:** Pass `br_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_mcsb_backup_coverage_and_immutability()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `[BR-1.1/BR-1.3]: Enforce automated Azure Backup via Azure Policy and BackupTier tags. | [BR-2.1/BR-2.2]: Secure backup traffic via Private Link and encrypt with Purge-Protected CMK.`. Adjust threshold flags in `br_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_18_mcsb_br_automated_policy_immutable_mua_guard import enforce_mcsb_backup_coverage_and_immutability, cleanup_resources; enforce_mcsb_backup_coverage_and_immutability(br_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Defender, Entra, or Azure Policy assignment.

### `code_19_mcsb_br_backup_monitoring_quarterly_dr_drill_guard.py` (`Subject-02 -> Notes [11, 14]`)
- **1. Activation Input:** Pass `dr_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_mcsb_backup_monitoring_and_dr_drills()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `[BR-3.1/BR-3.2]: Enable Azure Backup Center reporting and >6h job duration / coverage alerts. | [BR-4.1]: Tier-1 critical workloads require quarterly (<=90 days) non-production restore drills.`. Adjust threshold flags in `dr_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_19_mcsb_br_backup_monitoring_quarterly_dr_drill_guard import enforce_mcsb_backup_monitoring_and_dr_drills, cleanup_resources; enforce_mcsb_backup_monitoring_and_dr_drills(dr_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Defender, Entra, or Azure Policy assignment.

### `code_20_mcsb_ds_stride_sbom_oidc_sast_pipeline_guard.py` (`Subject-02 -> Notes [12, 14]`)
- **1. Activation Input:** Pass `ds_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_mcsb_shiftleft_devsecops()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `[DS-1.1/DS-1.2]: Complete STRIDE DFD threat modeling and assign a Security Champion. | [DS-2.1]: Generate SPDX/CycloneDX SBOM, enable Dependabot, and verify artifact signatures.`. Adjust threshold flags in `ds_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_20_mcsb_ds_stride_sbom_oidc_sast_pipeline_guard import enforce_mcsb_shiftleft_devsecops, cleanup_resources; enforce_mcsb_shiftleft_devsecops(ds_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Defender, Entra, or Azure Policy assignment.

### `code_21_mcsb_ds_dast_zap_signed_acr_audit_stream_guard.py` (`Subject-02 -> Notes [12, 14]`)
- **1. Activation Input:** Pass `rt_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_mcsb_dast_artifacts_and_devops_audit()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `[DS-5.1]: Run automated pre-production OWASP ZAP DAST on APIs/IDOR and correlate with SAST. | [DS-6.1]: Require multi-stage immutable images, cryptographic signing, and ACR CVE quarantine.`. Adjust threshold flags in `rt_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_21_mcsb_ds_dast_zap_signed_acr_audit_stream_guard import enforce_mcsb_dast_artifacts_and_devops_audit, cleanup_resources; enforce_mcsb_dast_artifacts_and_devops_audit(rt_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Defender, Entra, or Azure Policy assignment.

### `code_22_mcsb_ai_model_registry_prompt_shield_metaprompt_guard.py` (`Subject-02 -> Notes [13, 14]`)
- **1. Activation Input:** Pass `ai_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_mcsb_ai_model_and_prompt_defense()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `[AI-1.1]: Block unapproved models via Azure ML Model Registry hashes and Azure Policy Deny. | [AI-2.1]: Enforce multi-layered Azure AI Content Safety + Prompt Shields on input and output.`. Adjust threshold flags in `ai_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_22_mcsb_ai_model_registry_prompt_shield_metaprompt_guard import enforce_mcsb_ai_model_and_prompt_defense, cleanup_resources; enforce_mcsb_ai_model_and_prompt_defense(ai_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Defender, Entra, or Azure Policy assignment.

### `code_23_mcsb_ai_agent_hitl_defender_pyrit_redteam_guard.py` (`Subject-02 -> Notes [13, 14]`)
- **1. Activation Input:** Pass `ag_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_mcsb_ai_agent_monitoring_and_redteam()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `[AI-4.1/AI-5.1]: Enforce Agent Capability Manifest, Entra Agent ID, and HITL approval gates. | [AI-6.1]: Replace retired AI Anomaly Detector with Defender AI Threat Protection + Sentinel UEBA.`. Adjust threshold flags in `ag_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_23_mcsb_ai_agent_hitl_defender_pyrit_redteam_guard import enforce_mcsb_ai_agent_monitoring_and_redteam, cleanup_resources; enforce_mcsb_ai_agent_monitoring_and_redteam(ag_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Defender, Entra, or Azure Policy assignment.

### `code_24_mcsb_cis_v81_crosswalk_defender_portal_guard.py` (`Subject-02 -> Notes [14]`)
- **1. Activation Input:** Pass `cw_cfg: dict` (Tenant/Company ID, Subscription/Scope ID, Region, Resource ARN) + `sts_client` into `enforce_mcsb_cis_crosswalk_governance()`.
- **2. Strict vs. Relaxed Mutation:** Enforces `[MCSB-v2]: All 82 MCSB v2 controls (NS-1..AI-7) must be tracked in Microsoft Defender portal. | [CIS-v8.1]: Verify MCSB v2 to CIS Controls v8.1 mapping across all 12 security domains.`. Adjust threshold flags in `cw_cfg` only via peer-reviewed PR.
- **3. Live Run & Trigger:** `from code_24_mcsb_cis_v81_crosswalk_defender_portal_guard import enforce_mcsb_cis_crosswalk_governance, cleanup_resources; enforce_mcsb_cis_crosswalk_governance(cw_cfg, sts_client=sts)`
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` to pop active state and immediately revoke the corresponding Defender, Entra, or Azure Policy assignment.
