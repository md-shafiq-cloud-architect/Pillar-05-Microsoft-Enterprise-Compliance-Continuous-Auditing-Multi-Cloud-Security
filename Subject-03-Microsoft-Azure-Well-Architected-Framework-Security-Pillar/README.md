# Subject-03-Microsoft-Azure-Well-Architected-Framework-Security-Pillar

**Owner:** MD SHAFIQUL ISLAM SHRABAN (`md-shafiq-cloud-architect`)

**Source Notes:** `[1..46]` | **Critical Updates:** `[17 (Azure Linux), 19 (VNet Flow Logs), 29 (Azure Front Door)]`

## Part I — Architect X-Ray

- **`code_01_waf_security_pillar_guard.py`** (`Subject-03 -> Notes [1, 2, 3, 9]`): Azure Well-Architected Security Pillar & CIA Triad Posture Gatekeeper — Keywords: `WAF Security Pillar, CIA Triad, Azure Advisor Score, Baseline Guard`
- **`code_02_zero_trust_checklist_guard.py`** (`Subject-03 -> Notes [3, 4, 5, 6]`): Zero Trust 12-Point Security Checklist (SE:01 to SE:12) Validator — Keywords: `Zero Trust, Verify Explicitly, Assume Breach, SE01 SE12 Checklist`
- **`code_03_sdlc_supply_chain_guard.py`** (`Subject-03 -> Notes [6, 7, 10]`): Secure Development Lifecycle (SE:02) & Supply Chain Integrity Guard — Keywords: `SE02, Secure SDLC, SAST, DAST, Signed Artifacts, Golden Image`
- **`code_04_data_classification_guard.py`** (`Subject-03 -> Notes [6, 11]`): Data Classification Taxonomy & Confidential Storage Guard (SE:03) — Keywords: `SE03, Data Classification, Purview Taxonomy, PII Masking, HSM`
- **`code_05_segmentation_perimeter_guard.py`** (`Subject-03 -> Notes [8, 12]`): Multi-Layered Identity, Network & Control/Data Plane Segmentation (SE:04) — Keywords: `SE04, Segmentation, Blast Radius, Control Plane vs Data Plane, NSG`
- **`code_06_iam_zero_trust_pim_guard.py`** (`Subject-03 -> Notes [7, 13]`): Zero-Trust IAM, PIM JIT/JEA & Hybrid Sync Protection Guard (SE:05) — Keywords: `SE05, Entra ID, PIM JIT JEA, Break-Glass, Hybrid Sync Risk, Workload Identity`
- **`code_07_network_perimeter_egress_guard.py`** (`Subject-03 -> Notes [8, 14, 15]`): Zero-Trust Network Ingress/Egress Filtering & Forced Tunneling Guard (SE:06) — Keywords: `SE06, North-South East-West, Forced Tunneling, Azure Firewall IDPS, Bastion`
- **`code_08_data_encryption_tee_guard.py`** (`Subject-03 -> Notes [7, 16]`): 3-Stage Data Encryption (Rest, Transit TLS 1.2+, In-Use TEE) Guard (SE:07) — Keywords: `SE07, Encryption at Rest Transit In Use, TLS 1.2, CMK HSM, Confidential Computing`
- **`code_09_resource_hardening_azure_linux_guard.py`** (`Subject-03 -> Notes [6, 17]`): Resource Hardening, Azure Linux Standard & Enumeration Guard (SE:08) — Keywords: `SE08, Hardening, Azure Linux, CBL-Mariner EOL, Kudu FTP Block, 403 404 Leakage`
- **`code_10_secrets_keyvault_rotation_guard.py`** (`Subject-03 -> Notes [7, 18]`): Application Secrets Protection, Dual-Key Rotation & Zero-Hardcoding Guard (SE:09) — Keywords: `SE09, Key Vault, Managed HSM, Concurrent Secret Rotation, Precommit Hook`
- **`code_11_monitoring_vnet_flow_siem_guard.py`** (`Subject-03 -> Notes [6, 19]`): Holistic Monitoring, VNet Flow Logs Migration & SIEM Correlation Guard (SE:10) — Keywords: `SE10, VNet Flow Logs, NSG Flow Logs Retired, Sentinel SIEM, UEBA, NTP Sync`
- **`code_12_security_testing_incident_guard.py`** (`Subject-03 -> Notes [20, 21, 46]`): Adversarial Security Testing & Bridge-Team Incident Response Guard (SE:11 & SE:12) — Keywords: `SE11, SE12, Synthetic Test Data, Red Blue War Games, Bridge Team, High Fidelity Alert`
- **`code_13_landing_zone_shared_resp_guard.py`** (`Subject-03 -> Notes [22, 27]`): Workload Landing Zone, Subscription Vending & Noisy Neighbor Guard — Keywords: `Landing Zone, Shared Responsibility, Subscription Vending, Noisy Neighbor`
- **`code_14_ai_rag_grounding_lineage_guard.py`** (`Subject-03 -> Notes [23, 24, 25]`): AI Training, RAG Grounding Security Trimming & Data Lineage Guard — Keywords: `AI RAG Grounding, Security Trimming, Data Lineage, PII Redaction, Side-by-Side Index`
- **`code_15_responsible_ai_agent_escape_guard.py`** (`Subject-03 -> Notes [26]`): Responsible AI Content Safety, Agentic Escape Hatches & RTBF Guard — Keywords: `Responsible AI, Agentic Guardrails, Human in the Loop, Content Safety, RTBF`
- **`code_16_mission_critical_stamp_kv_guard.py`** (`Subject-03 -> Notes [28, 30]`): Mission-Critical Stateless Stamps, MSAL Caching & Stamp-Scoped Key Vault Guard — Keywords: `Mission Critical, Regional Stamps, MSAL Token Cache, Stamp Key Vault Throttling`
- **`code_17_front_door_global_edge_guard.py`** (`Subject-03 -> Notes [29, 39]`): Azure Front Door Global Edge Caching, Header Filtering & CDN Retirement Guard — Keywords: `Azure Front Door, Azure CDN Retired, X-Azure-FDID, WAF Prevention, Dog-Legging`
- **`code_18_saas_multitenant_isolation_guard.py`** (`Subject-03 -> Notes [31, 32, 33, 34, 35, 36]`): Multi-Tenant SaaS CIAM, Tenant-Scoped Data Isolation & COGS Governance Guard — Keywords: `SaaS Multitenancy, CIAM Federation, Tenant WHERE Isolation, COGS Tagging, MCSB`
- **`code_19_aks_apim_firewall_vwan_guard.py`** (`Subject-03 -> Notes [37, 38, 40, 41, 42, 43]`): Core Azure Services Security Guard (APIM, Azure Firewall, AKS Cilium, Virtual WAN) — Keywords: `APIM TLS 1.3, Azure Firewall SNAT, AKS Private Cilium, Virtual WAN GCMAES256`
- **`code_20_multiregion_dr_runbook_guard.py`** (`Subject-03 -> Notes [44, 45, 46]`): Multi-Region Disaster Recovery Tiers (Tier 0-3) & Failover/Failback Runbook Guard — Keywords: `Multi-Region DR, RTO RPO Tiers, Failover Failback Runbook, Chaos Drills, MTTR`


## Part II — Production Control, Mutation & Kill-Switch Manual (`code_01` to `code_20`)

### `code_01_waf_security_pillar_guard.py` (`Subject-03 -> Notes [1, 2, 3, 9]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target cloud resource IDs, region (`us-east-1`), and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Modify threshold/flag keys in payload before invocation; deprecated controls (`CBL-Mariner`, `NSG Flow Logs`, `Azure CDN Classic`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_01_waf_security_pillar_guard as mod; mod.evaluate_waf_security_posture(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_02_zero_trust_checklist_guard.py` (`Subject-03 -> Notes [3, 4, 5, 6]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target cloud resource IDs, region (`us-east-1`), and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Modify threshold/flag keys in payload before invocation; deprecated controls (`CBL-Mariner`, `NSG Flow Logs`, `Azure CDN Classic`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_02_zero_trust_checklist_guard as mod; mod.validate_se_checklist(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_03_sdlc_supply_chain_guard.py` (`Subject-03 -> Notes [6, 7, 10]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target cloud resource IDs, region (`us-east-1`), and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Modify threshold/flag keys in payload before invocation; deprecated controls (`CBL-Mariner`, `NSG Flow Logs`, `Azure CDN Classic`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_03_sdlc_supply_chain_guard as mod; mod.enforce_sdlc_pipeline_gate(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_04_data_classification_guard.py` (`Subject-03 -> Notes [6, 11]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target cloud resource IDs, region (`us-east-1`), and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Modify threshold/flag keys in payload before invocation; deprecated controls (`CBL-Mariner`, `NSG Flow Logs`, `Azure CDN Classic`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_04_data_classification_guard as mod; mod.enforce_data_classification(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_05_segmentation_perimeter_guard.py` (`Subject-03 -> Notes [8, 12]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target cloud resource IDs, region (`us-east-1`), and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Modify threshold/flag keys in payload before invocation; deprecated controls (`CBL-Mariner`, `NSG Flow Logs`, `Azure CDN Classic`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_05_segmentation_perimeter_guard as mod; mod.validate_segmentation_design(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_06_iam_zero_trust_pim_guard.py` (`Subject-03 -> Notes [7, 13]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target cloud resource IDs, region (`us-east-1`), and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Modify threshold/flag keys in payload before invocation; deprecated controls (`CBL-Mariner`, `NSG Flow Logs`, `Azure CDN Classic`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_06_iam_zero_trust_pim_guard as mod; mod.enforce_iam_zero_trust(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_07_network_perimeter_egress_guard.py` (`Subject-03 -> Notes [8, 14, 15]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target cloud resource IDs, region (`us-east-1`), and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Modify threshold/flag keys in payload before invocation; deprecated controls (`CBL-Mariner`, `NSG Flow Logs`, `Azure CDN Classic`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_07_network_perimeter_egress_guard as mod; mod.enforce_network_perimeter(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_08_data_encryption_tee_guard.py` (`Subject-03 -> Notes [7, 16]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target cloud resource IDs, region (`us-east-1`), and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Modify threshold/flag keys in payload before invocation; deprecated controls (`CBL-Mariner`, `NSG Flow Logs`, `Azure CDN Classic`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_08_data_encryption_tee_guard as mod; mod.enforce_three_stage_encryption(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_09_resource_hardening_azure_linux_guard.py` (`Subject-03 -> Notes [6, 17]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target cloud resource IDs, region (`us-east-1`), and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Modify threshold/flag keys in payload before invocation; deprecated controls (`CBL-Mariner`, `NSG Flow Logs`, `Azure CDN Classic`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_09_resource_hardening_azure_linux_guard as mod; mod.enforce_resource_hardening(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_10_secrets_keyvault_rotation_guard.py` (`Subject-03 -> Notes [7, 18]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target cloud resource IDs, region (`us-east-1`), and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Modify threshold/flag keys in payload before invocation; deprecated controls (`CBL-Mariner`, `NSG Flow Logs`, `Azure CDN Classic`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_10_secrets_keyvault_rotation_guard as mod; mod.enforce_secret_hygiene(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_11_monitoring_vnet_flow_siem_guard.py` (`Subject-03 -> Notes [6, 19]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target cloud resource IDs, region (`us-east-1`), and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Modify threshold/flag keys in payload before invocation; deprecated controls (`CBL-Mariner`, `NSG Flow Logs`, `Azure CDN Classic`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_11_monitoring_vnet_flow_siem_guard as mod; mod.enforce_monitoring_telemetry(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_12_security_testing_incident_guard.py` (`Subject-03 -> Notes [20, 21, 46]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target cloud resource IDs, region (`us-east-1`), and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Modify threshold/flag keys in payload before invocation; deprecated controls (`CBL-Mariner`, `NSG Flow Logs`, `Azure CDN Classic`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_12_security_testing_incident_guard as mod; mod.enforce_testing_and_ir_readiness(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_13_landing_zone_shared_resp_guard.py` (`Subject-03 -> Notes [22, 27]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target cloud resource IDs, region (`us-east-1`), and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Modify threshold/flag keys in payload before invocation; deprecated controls (`CBL-Mariner`, `NSG Flow Logs`, `Azure CDN Classic`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_13_landing_zone_shared_resp_guard as mod; mod.validate_landing_zone_vending(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_14_ai_rag_grounding_lineage_guard.py` (`Subject-03 -> Notes [23, 24, 25]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target cloud resource IDs, region (`us-east-1`), and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Modify threshold/flag keys in payload before invocation; deprecated controls (`CBL-Mariner`, `NSG Flow Logs`, `Azure CDN Classic`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_14_ai_rag_grounding_lineage_guard as mod; mod.enforce_ai_grounding_guard(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_15_responsible_ai_agent_escape_guard.py` (`Subject-03 -> Notes [26]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target cloud resource IDs, region (`us-east-1`), and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Modify threshold/flag keys in payload before invocation; deprecated controls (`CBL-Mariner`, `NSG Flow Logs`, `Azure CDN Classic`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_15_responsible_ai_agent_escape_guard as mod; mod.enforce_agentic_safeguards(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_16_mission_critical_stamp_kv_guard.py` (`Subject-03 -> Notes [28, 30]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target cloud resource IDs, region (`us-east-1`), and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Modify threshold/flag keys in payload before invocation; deprecated controls (`CBL-Mariner`, `NSG Flow Logs`, `Azure CDN Classic`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_16_mission_critical_stamp_kv_guard as mod; mod.enforce_mission_critical_stamp(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_17_front_door_global_edge_guard.py` (`Subject-03 -> Notes [29, 39]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target cloud resource IDs, region (`us-east-1`), and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Modify threshold/flag keys in payload before invocation; deprecated controls (`CBL-Mariner`, `NSG Flow Logs`, `Azure CDN Classic`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_17_front_door_global_edge_guard as mod; mod.enforce_front_door_edge_guard(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_18_saas_multitenant_isolation_guard.py` (`Subject-03 -> Notes [31, 32, 33, 34, 35, 36]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target cloud resource IDs, region (`us-east-1`), and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Modify threshold/flag keys in payload before invocation; deprecated controls (`CBL-Mariner`, `NSG Flow Logs`, `Azure CDN Classic`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_18_saas_multitenant_isolation_guard as mod; mod.enforce_saas_tenant_isolation(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_19_aks_apim_firewall_vwan_guard.py` (`Subject-03 -> Notes [37, 38, 40, 41, 42, 43]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target cloud resource IDs, region (`us-east-1`), and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Modify threshold/flag keys in payload before invocation; deprecated controls (`CBL-Mariner`, `NSG Flow Logs`, `Azure CDN Classic`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_19_aks_apim_firewall_vwan_guard as mod; mod.enforce_core_services_hardening(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_20_multiregion_dr_runbook_guard.py` (`Subject-03 -> Notes [44, 45, 46]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target cloud resource IDs, region (`us-east-1`), and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Modify threshold/flag keys in payload before invocation; deprecated controls (`CBL-Mariner`, `NSG Flow Logs`, `Azure CDN Classic`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_20_multiregion_dr_runbook_guard as mod; mod.validate_dr_tier_and_runbooks(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.
