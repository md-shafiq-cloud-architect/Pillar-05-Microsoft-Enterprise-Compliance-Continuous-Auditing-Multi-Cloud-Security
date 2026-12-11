# Subject-04-Microsoft-Azure-AI-Security-and-Governance

**Owner:** MD SHAFIQUL ISLAM SHRABAN (`md-shafiq-cloud-architect`)

**Source Notes:** `[1..46]` | **Critical Updates Enforced:** `[16 (Groundedness Filter Retirement), 20 (Custom Categories Retirement), 22 & 36 (Modified Abuse Monitoring Cutoff), 23 (Assistants API Retirement)]`


## Part I — Architect X-Ray (`code_01` to `code_20`)

- **`code_01_foundry_monitoring_sla_guard.py`** (`Subject-04 -> Notes [1, 8, 9]`): Microsoft Foundry Agent Monitoring Dashboard, SLA Latency & Success Rate Guard — Keywords: `Foundry Monitoring, Latency 10s, Run Success Rate 95, Log Analytics Reader`
- **`code_02_entra_keyless_trace_ingestion_guard.py`** (`Subject-04 -> Notes [2, 4]`): Keyless Microsoft Entra Trace Ingestion & Local Auth Disable Guard — Keywords: `Entra Trace Ingestion, ProjectManagedIdentity, Disable Local Auth, AppInsights`
- **`code_03_sensitive_trace_pii_table_guard.py`** (`Subject-04 -> Notes [3, 4]`): Sensitive Trace Content Protection (AppGenAIContent) & PII Redaction Guard — Keywords: `AppGenAIContent, Privileged Monitoring Data Reader, PII Redaction, Trace Replay`
- **`code_04_tool_governance_mcp_allowlist_guard.py`** (`Subject-04 -> Notes [4, 5]`): Save-Time Policy & Runtime Project toolControls MCP Allowlist Guard — Keywords: `toolControls, defaultAction Deny, approvedMcpEndpoints, Single Wildcard Rule`
- **`code_05_model_approval_eligibility_guard.py`** (`Subject-04 -> Notes [5]`): Approved Models Trailing-Slash & Direct-From-Azure Eligibility Guard — Keywords: `allowedAssetIds, Trailing Slash Prefix, onlyAllowDirectFromAzure, denyPreviewModels`
- **`code_06_hosted_agent_image_digest_guard.py`** (`Subject-04 -> Notes [6]`): Hosted Agent Container Image Digest (@sha256) & Agent Kind Governance Guard — Keywords: `allowedContainerImages, deniedAgentKinds, SHA256 Digest, Mutable Tag Block`
- **`code_07_hosted_agent_egress_secret_header_guard.py`** (`Subject-04 -> Notes [7, 14]`): Hosted Agent Egress Proxy, Blocked Routing Headers & Secret-Backed Transform Guard — Keywords: `egressPolicy, permittedDestinations, valueRef secretRef, Blocked Routing Headers`
- **`code_08_guardrails_harm_prompt_shields_guard.py`** (`Subject-04 -> Notes [13, 15, 16, 20, 21]`): Core Harm Content Filters, Prompt Shields & Base-64 Spotlighting Guard — Keywords: `DefaultV2, Prompt Shields, Document Attacks, Spotlighting Base64, XML Delimiters`
- **`code_09_pii_groundedness_migration_blocklist_guard.py`** (`Subject-04 -> Notes [16, 19]`): PII Filter, Text Blocklists & Retiring Groundedness Filter Migration Guard — Keywords: `PII Annotate and Block, Text Blocklist Regex, Groundedness Filter Retirement`
- **`code_10_task_adherence_provenance_watermark_guard.py`** (`Subject-04 -> Notes [17, 18, 21, 22]`): Agentic Task Adherence HITL, Protected Material & C2PA Provenance Watermark Guard — Keywords: `Task Adherence, Protected Material Code, Text Watermarking, C2PA Provenance`
- **`code_11_keyless_entra_assistants_retirement_guard.py`** (`Subject-04 -> Notes [22, 23, 26, 36]`): Keyless Entra ID Inference, Assistants API Retirement & Abuse Monitoring Cutoff Guard — Keywords: `Keyless Entra ID, Custom Subdomain, Assistants API Retired, Modified Abuse Monitoring`
- **`code_12_foundry_rbac_isolation_guard.py`** (`Subject-04 -> Notes [24, 25]`): Foundry RBAC Role Isolation & Deprecated Azure AI Developer Role Blocker — Keywords: `Foundry User, Foundry Project Manager, Foundry Account Owner, Agent Consumer, RBAC`
- **`code_13_private_vnet_subnet_dns_guard.py`** (`Subject-04 -> Notes [27, 41, 42]`): Foundry Private Networking, Delegated /27 Subnet & Private DNS Forwarding Guard — Keywords: `BYO VNet Injection, Delegated Subnet /27, Private Endpoint, 168.63.129.16 DNS`
- **`code_14_managed_vnet_nsp_perimeter_guard.py`** (`Subject-04 -> Notes [28, 29]`): Managed Virtual Network Approved Outbound & Network Security Perimeter (NSP) Guard — Keywords: `Managed Virtual Network, AllowOnlyApprovedOutbound, Network Security Perimeter, NSP Enforced`
- **`code_15_cmk_keyvault_purge_protection_guard.py`** (`Subject-04 -> Notes [30, 31, 34, 35]`): Customer-Managed Key (CMK) Encryption, Soft-Delete & Purge Protection Guard — Keywords: `Customer Managed Keys, Key Vault Purge Protection, 2048-bit RSA, Key Vault Crypto User`
- **`code_16_ai_gateway_token_limit_byom_guard.py`** (`Subject-04 -> Notes [37, 38, 43]`): Azure AI Gateway / APIM Token Rate-Limit, Quota & Secure BYOM OBO Guard — Keywords: `Azure AI Gateway, llm-token-limit, Tokens Per Minute, BYOM, No OBO Token Forward`
- **`code_17_agent365_private_ca_trust_guard.py`** (`Subject-04 -> Notes [32, 39, 44]`): Microsoft Agent 365 Observability Role & Private CA Certificate Chain Guard — Keywords: `Agent 365, Agent365.Observability.OtelWrite, Private CA Trust, SKI AKI Extensions`
- **`code_18_iac_bicep_terraform_lock_guard.py`** (`Subject-04 -> Notes [10, 32, 40]`): Repeatable IaC Provisioning (Bicep/AzAPI) & CanNotDelete Resource Lock Guard — Keywords: `Bicep IaC, Terraform AzAPI, CanNotDelete Lock, User-Assigned Managed Identity`
- **`code_19_foundry_agent_dr_failover_guard.py`** (`Subject-04 -> Notes [10, 11, 12, 32, 33]`): Foundry Agent Service Disaster Recovery, Cosmos PITR & 48-Hour Account Restore Guard — Keywords: `Foundry Agent DR, Cosmos DB PITR, GZRS Storage, 48-Hour Soft Delete, Destructive Reset`
- **`code_20_azure_gov_sovereign_compliance_guard.py`** (`Subject-04 -> Notes [45, 46]`): Azure Government Sovereign Endpoints (.us) & Compliance Audit Scope Guard — Keywords: `Azure Government, usgovvirginia, usgovarizona, ai.azure.us, Compliance Offerings`

## Part II — Production Control, Mutation & Kill-Switch Manual (`code_01` to `code_20`)

### `code_01_foundry_monitoring_sla_guard.py` (`Subject-04 -> Notes [1, 8, 9]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target Foundry/Azure resource IDs, region, and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Adjust threshold/flag keys in payload before CI/CD execution; retired APIs (`Assistants API`, `Custom Categories`, `Groundedness Filter`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_01_foundry_monitoring_sla_guard as mod; mod.enforce_foundry_monitoring_sla(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for deterministic reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_02_entra_keyless_trace_ingestion_guard.py` (`Subject-04 -> Notes [2, 4]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target Foundry/Azure resource IDs, region, and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Adjust threshold/flag keys in payload before CI/CD execution; retired APIs (`Assistants API`, `Custom Categories`, `Groundedness Filter`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_02_entra_keyless_trace_ingestion_guard as mod; mod.enforce_keyless_trace_ingestion(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for deterministic reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_03_sensitive_trace_pii_table_guard.py` (`Subject-04 -> Notes [3, 4]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target Foundry/Azure resource IDs, region, and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Adjust threshold/flag keys in payload before CI/CD execution; retired APIs (`Assistants API`, `Custom Categories`, `Groundedness Filter`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_03_sensitive_trace_pii_table_guard as mod; mod.enforce_protected_trace_content(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for deterministic reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_04_tool_governance_mcp_allowlist_guard.py` (`Subject-04 -> Notes [4, 5]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target Foundry/Azure resource IDs, region, and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Adjust threshold/flag keys in payload before CI/CD execution; retired APIs (`Assistants API`, `Custom Categories`, `Groundedness Filter`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_04_tool_governance_mcp_allowlist_guard as mod; mod.enforce_foundry_tool_governance(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for deterministic reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_05_model_approval_eligibility_guard.py` (`Subject-04 -> Notes [5]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target Foundry/Azure resource IDs, region, and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Adjust threshold/flag keys in payload before CI/CD execution; retired APIs (`Assistants API`, `Custom Categories`, `Groundedness Filter`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_05_model_approval_eligibility_guard as mod; mod.enforce_model_deployment_policy(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for deterministic reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_06_hosted_agent_image_digest_guard.py` (`Subject-04 -> Notes [6]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target Foundry/Azure resource IDs, region, and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Adjust threshold/flag keys in payload before CI/CD execution; retired APIs (`Assistants API`, `Custom Categories`, `Groundedness Filter`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_06_hosted_agent_image_digest_guard as mod; mod.enforce_hosted_agent_image(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for deterministic reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_07_hosted_agent_egress_secret_header_guard.py` (`Subject-04 -> Notes [7, 14]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target Foundry/Azure resource IDs, region, and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Adjust threshold/flag keys in payload before CI/CD execution; retired APIs (`Assistants API`, `Custom Categories`, `Groundedness Filter`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_07_hosted_agent_egress_secret_header_guard as mod; mod.enforce_hosted_egress_policy(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for deterministic reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_08_guardrails_harm_prompt_shields_guard.py` (`Subject-04 -> Notes [13, 15, 16, 20, 21]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target Foundry/Azure resource IDs, region, and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Adjust threshold/flag keys in payload before CI/CD execution; retired APIs (`Assistants API`, `Custom Categories`, `Groundedness Filter`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_08_guardrails_harm_prompt_shields_guard as mod; mod.enforce_guardrails_and_shields(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for deterministic reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_09_pii_groundedness_migration_blocklist_guard.py` (`Subject-04 -> Notes [16, 19]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target Foundry/Azure resource IDs, region, and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Adjust threshold/flag keys in payload before CI/CD execution; retired APIs (`Assistants API`, `Custom Categories`, `Groundedness Filter`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_09_pii_groundedness_migration_blocklist_guard as mod; mod.enforce_pii_and_groundedness_migration(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for deterministic reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_10_task_adherence_provenance_watermark_guard.py` (`Subject-04 -> Notes [17, 18, 21, 22]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target Foundry/Azure resource IDs, region, and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Adjust threshold/flag keys in payload before CI/CD execution; retired APIs (`Assistants API`, `Custom Categories`, `Groundedness Filter`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_10_task_adherence_provenance_watermark_guard as mod; mod.enforce_adherence_and_provenance(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for deterministic reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_11_keyless_entra_assistants_retirement_guard.py` (`Subject-04 -> Notes [22, 23, 26, 36]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target Foundry/Azure resource IDs, region, and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Adjust threshold/flag keys in payload before CI/CD execution; retired APIs (`Assistants API`, `Custom Categories`, `Groundedness Filter`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_11_keyless_entra_assistants_retirement_guard as mod; mod.enforce_keyless_and_modern_agent_api(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for deterministic reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_12_foundry_rbac_isolation_guard.py` (`Subject-04 -> Notes [24, 25]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target Foundry/Azure resource IDs, region, and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Adjust threshold/flag keys in payload before CI/CD execution; retired APIs (`Assistants API`, `Custom Categories`, `Groundedness Filter`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_12_foundry_rbac_isolation_guard as mod; mod.enforce_foundry_rbac_isolation(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for deterministic reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_13_private_vnet_subnet_dns_guard.py` (`Subject-04 -> Notes [27, 41, 42]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target Foundry/Azure resource IDs, region, and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Adjust threshold/flag keys in payload before CI/CD execution; retired APIs (`Assistants API`, `Custom Categories`, `Groundedness Filter`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_13_private_vnet_subnet_dns_guard as mod; mod.enforce_private_foundry_network(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for deterministic reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_14_managed_vnet_nsp_perimeter_guard.py` (`Subject-04 -> Notes [28, 29]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target Foundry/Azure resource IDs, region, and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Adjust threshold/flag keys in payload before CI/CD execution; retired APIs (`Assistants API`, `Custom Categories`, `Groundedness Filter`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_14_managed_vnet_nsp_perimeter_guard as mod; mod.enforce_managed_vnet_and_nsp(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for deterministic reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_15_cmk_keyvault_purge_protection_guard.py` (`Subject-04 -> Notes [30, 31, 34, 35]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target Foundry/Azure resource IDs, region, and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Adjust threshold/flag keys in payload before CI/CD execution; retired APIs (`Assistants API`, `Custom Categories`, `Groundedness Filter`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_15_cmk_keyvault_purge_protection_guard as mod; mod.enforce_foundry_cmk_encryption(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for deterministic reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_16_ai_gateway_token_limit_byom_guard.py` (`Subject-04 -> Notes [37, 38, 43]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target Foundry/Azure resource IDs, region, and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Adjust threshold/flag keys in payload before CI/CD execution; retired APIs (`Assistants API`, `Custom Categories`, `Groundedness Filter`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_16_ai_gateway_token_limit_byom_guard as mod; mod.enforce_ai_gateway_governance(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for deterministic reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_17_agent365_private_ca_trust_guard.py` (`Subject-04 -> Notes [32, 39, 44]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target Foundry/Azure resource IDs, region, and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Adjust threshold/flag keys in payload before CI/CD execution; retired APIs (`Assistants API`, `Custom Categories`, `Groundedness Filter`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_17_agent365_private_ca_trust_guard as mod; mod.enforce_agent365_and_private_ca(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for deterministic reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_18_iac_bicep_terraform_lock_guard.py` (`Subject-04 -> Notes [10, 32, 40]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target Foundry/Azure resource IDs, region, and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Adjust threshold/flag keys in payload before CI/CD execution; retired APIs (`Assistants API`, `Custom Categories`, `Groundedness Filter`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_18_iac_bicep_terraform_lock_guard as mod; mod.enforce_iac_and_resource_locks(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for deterministic reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_19_foundry_agent_dr_failover_guard.py` (`Subject-04 -> Notes [10, 11, 12, 32, 33]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target Foundry/Azure resource IDs, region, and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Adjust threshold/flag keys in payload before CI/CD execution; retired APIs (`Assistants API`, `Custom Categories`, `Groundedness Filter`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_19_foundry_agent_dr_failover_guard as mod; mod.enforce_foundry_dr_readiness(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for deterministic reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.

### `code_20_azure_gov_sovereign_compliance_guard.py` (`Subject-04 -> Notes [45, 46]`)
- **1. Activation Inputs:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and pass target Foundry/Azure resource IDs, region, and compliance payload dictionary.
- **2. Strict vs. Relaxed Tuning:** Adjust threshold/flag keys in payload before CI/CD execution; retired APIs (`Assistants API`, `Custom Categories`, `Groundedness Filter`) stay permanently locked.
- **3. Live Execution Trigger:** Run `import code_20_azure_gov_sovereign_compliance_guard as mod; mod.enforce_sovereign_gov_compliance(payload)` inside pre-deployment CI/CD gates.
- **4. Emergency Kill-Switch:** Execute `mod.cleanup_resources(<created_ids>)` for deterministic reverse-order deletion and immediately revoke temporary IAM/GitHub tokens.
