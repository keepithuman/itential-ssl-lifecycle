# Solution Design: SSL/TLS Certificate Lifecycle Management

**Date:** 2026-05-26
**Status:** Draft — pending engineer approval
**Environment:** Greenfield Itential platform

---

## A. Environment Summary

Brand-new Itential platform. No existing workflows, projects, templates, or IAG services. All components built from scratch. External systems (Vault, CyberArk, AWS SM, NGINX, F5) are accessed exclusively via Python IAG services — no Itential adapters required. The platform provides orchestration, scheduling, approval gates, and IAG execution.

---

## B. Requirements Resolution

| Spec Requirement | Status | Resolution |
|-----------------|--------|------------|
| Certificate request intake | ✅ | JSON Form → Orchestrator workflow |
| Manual approval gate (new requests) | ✅ | Built-in `manual` task in orchestrator |
| Generate private key + CSR | ✅ | `ssl_generate_csr.py` IAG service |
| CA submission — Let's Encrypt | ✅ | `ssl_obtain_acme.py` IAG service |
| CA submission — Vault PKI | ✅ | `ssl_obtain_vault_pki.py` IAG service |
| Secrets — HashiCorp Vault | ✅ | `ssl_secrets_client.py` → Vault backend |
| Secrets — CyberArk | ✅ | `ssl_secrets_client.py` → CyberArk backend |
| Secrets — AWS Secrets Manager | ✅ | `ssl_secrets_client.py` → AWS SM backend |
| Deploy to NGINX | ✅ | `ssl_deploy_nginx.py` IAG service |
| Deploy to F5 BIG-IP | ✅ | `ssl_deploy_f5.py` IAG service |
| TLS handshake verification | ✅ | `ssl_verify_tls.py` IAG service |
| Per-endpoint rollback | ✅ | `ssl_rollback.py` IAG service |
| Expiry monitoring + alerting | ✅ | `ssl_expiry_sweep.py` + scheduled trigger |
| Auto-renewal (30-day threshold) | ✅ | Sweep triggers Obtain → Deploy child workflows |
| Audit trail | ✅ | Job variables retained in Itential job record |
| Scheduled daily sweep | ✅ | Operations Manager scheduled trigger |

---

## C. Design Decisions

| Decision | In This Environment |
|----------|---------------------|
| Secrets backend selection | Runtime parameter `secrets_backend` ∈ `{vault, cyberark, aws}` — caller sets it per invocation |
| CA selection | Runtime parameter `ca_type` ∈ `{acme, vault_pki}` — caller sets it per domain |
| Key type default | RSA-2048; ECDSA P-256 selectable via `key_type` input |
| Approval bypass | `is_renewal: true` flag skips the manual approval task |
| Deploy order | Sequential per endpoint — verify each before moving to next |
| Retry on verify failure | One retry of deploy, then escalate (set `verification_failed: true` in job) |
| Rollback trigger | Any endpoint where `verify` fails after retry |
| Alert mechanism | `newVariable` task sets alert payload; caller wires to notification (email/ITSM) |
| Project name | `SSL_Certificate_Lifecycle` |
| IAG service directory | `iag/ssl/` under use-case directory |

---

## D. Modular Design — Parent / Child Split

Each logical phase is an independently testable child workflow. The orchestrator sequences them via `childJob`. The sweep runner is a separate scheduled workflow.

```
Orchestrator (ssl_orchestrator)
  │
  ├── [approval gate — manual task, skipped if is_renewal=true]
  │
  ├── childJob → WF-01: Generate CSR          (ssl_generate_csr)
  ├── childJob → WF-02: Obtain Certificate    (ssl_obtain_cert)
  │                     ├── ACME path (acme)
  │                     └── Vault PKI path (vault_pki)
  ├── childJob → WF-03: Deploy Certificate    (ssl_deploy)
  │                     ├── per-endpoint loop
  │                     │   ├── Deploy NGINX  or  Deploy F5
  │                     │   ├── Verify TLS
  │                     │   └── Rollback if verify fails (after 1 retry)
  │                     └── returns: deployed_endpoints[], failed_endpoints[]
  └── [audit record task]

Sweep Workflow (ssl_expiry_sweep) — scheduled daily
  │
  ├── IAG: ssl_expiry_sweep.py → returns expiring_certs[]
  ├── loop → for each expiring cert:
  │          ├── if days_remaining ≤ 30: childJob → Orchestrator (is_renewal=true)
  │          └── if days_remaining ≤ 14/7/1: newVariable → alert payload
  └── [alert task for non-auto-renewed certs]
```

---

## E. Component Inventory

| # | Component | Type | Action | Notes |
|---|-----------|------|--------|-------|
| 1 | `ssl_secrets_client.py` | IAG Python service | Build | Abstraction layer; routes to Vault/CyberArk/AWS SM |
| 2 | `ssl_generate_csr.py` | IAG Python service | Build | RSA-2048 or ECDSA P-256 key + CSR; stores key via secrets client |
| 3 | `ssl_obtain_acme.py` | IAG Python service | Build | Let's Encrypt ACME submission; stores cert+chain via secrets client |
| 4 | `ssl_obtain_vault_pki.py` | IAG Python service | Build | Vault PKI submission; stores cert+chain via secrets client |
| 5 | `ssl_deploy_nginx.py` | IAG Python service | Build | SSH deploy to NGINX; reloads service |
| 6 | `ssl_deploy_f5.py` | IAG Python service | Build | iControlREST deploy to F5 BIG-IP; updates SSL profile |
| 7 | `ssl_verify_tls.py` | IAG Python service | Build | TLS handshake; validates cert subject, SANs, chain, expiry |
| 8 | `ssl_rollback.py` | IAG Python service | Build | Retrieves previous version from secrets backend; redeploys |
| 9 | `ssl_expiry_sweep.py` | IAG Python service | Build | Queries secrets backend for all tracked certs; returns those within threshold |
| 10 | `SSL Request Form` | JSON Form | Build | Inputs: domain, SANs, key_type, ca_type, secrets_backend, endpoints[], is_renewal |
| 11 | `WF-01 Generate CSR` | Child Workflow | Build | Calls IAG #2; outputs: csr, key_ref (vault path/secret ID) |
| 12 | `WF-02 Obtain Certificate` | Child Workflow | Build | Branches on ca_type; calls IAG #3 or #4; outputs: cert_ref, chain_ref, expires_at |
| 13 | `WF-03 Deploy Certificate` | Child Workflow | Build | Loops endpoints; calls IAG #5 or #6 per type; calls IAG #7 (verify); calls IAG #8 (rollback) on failure |
| 14 | `ssl_orchestrator` | Parent Workflow | Build | Sequences WF-01 → WF-02 → WF-03; approval gate; audit record |
| 15 | `ssl_expiry_sweep` | Sweep Workflow | Build | Scheduled daily; calls IAG #9; loops results; triggers orchestrator for renewals |
| 16 | `SSL Certificate Lifecycle` | Ops Manager Trigger (Manual) | Build | Wires JSON Form to orchestrator; entry point for new requests |
| 17 | `SSL Expiry Sweep (Daily)` | Ops Manager Trigger (Scheduled) | Build | Runs `ssl_expiry_sweep` daily at 06:00 UTC |
| 18 | `SSL_Certificate_Lifecycle` | Project | Build | Contains all components above |

---

## F. IAG Service Specifications

### `ssl_secrets_client.py`
**Inputs:** `action` (store/retrieve/rollback), `secrets_backend` (vault/cyberark/aws), `secret_path`, `secret_data` (for store), `backend_config` (URL, auth params)
**Outputs:** `secret_data`, `version`, `status`
**Libraries:** `hvac`, `boto3`, `requests`

### `ssl_generate_csr.py`
**Inputs:** `domain`, `sans[]`, `key_type` (rsa2048/ecdsa_p256), `secrets_backend`, `backend_config`, `secret_path_prefix`
**Outputs:** `csr_pem`, `key_ref` (path in secrets backend), `status`
**Libraries:** `cryptography`

### `ssl_obtain_acme.py`
**Inputs:** `csr_pem`, `acme_account_key_ref`, `secrets_backend`, `backend_config`, `cert_path_prefix`
**Outputs:** `cert_pem`, `chain_pem`, `cert_ref`, `expires_at`, `status`
**Libraries:** `acme`, `josepy`, `requests`

### `ssl_obtain_vault_pki.py`
**Inputs:** `csr_pem`, `vault_pki_mount`, `vault_pki_role`, `vault_url`, `vault_token_ref`, `cert_path_prefix`, `secrets_backend`, `backend_config`
**Outputs:** `cert_pem`, `chain_pem`, `cert_ref`, `expires_at`, `status`
**Libraries:** `hvac`

### `ssl_deploy_nginx.py`
**Inputs:** `host`, `ssh_key_ref`, `cert_ref`, `key_ref`, `chain_ref`, `cert_path`, `key_path`, `chain_path`, `secrets_backend`, `backend_config`
**Outputs:** `deployed`, `reload_status`, `status`, `error`
**Libraries:** `paramiko`, retrieves creds via secrets client

### `ssl_deploy_f5.py`
**Inputs:** `f5_host`, `f5_user`, `f5_pass_ref`, `cert_ref`, `key_ref`, `chain_ref`, `ssl_profile_name`, `partition`, `secrets_backend`, `backend_config`
**Outputs:** `deployed`, `profile_updated`, `status`, `error`
**Libraries:** `requests` (iControlREST)

### `ssl_verify_tls.py`
**Inputs:** `host`, `port` (default 443), `expected_domain`, `expected_sans[]`, `expected_expires_at`
**Outputs:** `verified`, `served_subject`, `served_sans[]`, `served_expires_at`, `chain_valid`, `status`, `error`
**Libraries:** `ssl`, `socket`, `cryptography` (for cert parsing)

### `ssl_rollback.py`
**Inputs:** `endpoint_type` (nginx/f5), `endpoint_config`, `cert_path_prefix`, `secrets_backend`, `backend_config`
**Outputs:** `rolled_back`, `version_restored`, `status`, `error`

### `ssl_expiry_sweep.py`
**Inputs:** `secrets_backend`, `backend_config`, `cert_index_path`, `alert_thresholds[]` (default: [30,14,7,1])
**Outputs:** `expiring_certs[]` (each with: cert_ref, domain, expires_at, days_remaining, threshold_breached)
**Libraries:** `hvac`/`boto3`/`requests`

---

## G. Workflow Variable Map

### ssl_orchestrator inputs
| Variable | Type | Source |
|----------|------|--------|
| `domain` | string | JSON Form |
| `sans` | array | JSON Form |
| `key_type` | string | JSON Form (default: rsa2048) |
| `ca_type` | string | JSON Form (acme / vault_pki) |
| `secrets_backend` | string | JSON Form (vault / cyberark / aws) |
| `backend_config` | object | JSON Form (URL, auth params) |
| `endpoints` | array | JSON Form (each: {type, host, ...}) |
| `is_renewal` | boolean | JSON Form (default: false) |

### ssl_orchestrator outputs (job variables set)
| Variable | Set by |
|----------|--------|
| `csr_pem` | WF-01 |
| `key_ref` | WF-01 |
| `cert_ref` | WF-02 |
| `chain_ref` | WF-02 |
| `expires_at` | WF-02 |
| `deployed_endpoints` | WF-03 |
| `failed_endpoints` | WF-03 |
| `audit_record` | Orchestrator final task |

---

## H. Implementation Plan — Build Order

Build and test each IAG service independently before building any workflow. Build child workflows before the orchestrator. Build the orchestrator last.

| Step | Component | Build | Test Method |
|------|-----------|-------|-------------|
| 1 | IAG setup — install Python packages | IAG config | `pip list` confirms packages present |
| 2 | `ssl_secrets_client.py` | IAG service | Call directly with each backend; verify store/retrieve/rollback |
| 3 | `ssl_generate_csr.py` | IAG service | Call with test domain; verify CSR PEM output and key stored in backend |
| 4 | `ssl_obtain_vault_pki.py` | IAG service | Call with test CSR against Vault PKI; verify cert PEM returned and stored |
| 5 | `ssl_obtain_acme.py` | IAG service | Call with test CSR (Let's Encrypt staging); verify cert returned and stored |
| 6 | `ssl_verify_tls.py` | IAG service | Call against a known-good HTTPS endpoint; verify all fields match |
| 7 | `ssl_deploy_nginx.py` | IAG service | Call against test NGINX host; verify cert written and service reloaded |
| 8 | `ssl_deploy_f5.py` | IAG service | Call against test F5; verify cert uploaded and SSL profile updated |
| 9 | `ssl_rollback.py` | IAG service | Store two cert versions; call rollback; verify previous version deployed |
| 10 | `ssl_expiry_sweep.py` | IAG service | Seed test certs with known expiry dates; verify correct ones returned |
| 11 | `SSL Request Form` | JSON Form | Render form; submit test values; verify payload structure |
| 12 | `WF-01 Generate CSR` | Child Workflow | Run with test inputs; verify `csr_pem` and `key_ref` outputs |
| 13 | `WF-02 Obtain Certificate` | Child Workflow | Run with test CSR; verify `cert_ref`, `chain_ref`, `expires_at` outputs |
| 14 | `WF-03 Deploy Certificate` | Child Workflow | Run with test endpoints; verify deploy + verify + rollback path |
| 15 | `ssl_orchestrator` | Parent Workflow | End-to-end run — new request with approval; verify full chain completes |
| 16 | `ssl_expiry_sweep` | Sweep Workflow | Run manually; verify renewal triggers for certs within threshold |
| 17 | Ops Manager triggers | Triggers | Wire manual trigger to form; wire scheduled trigger to sweep; test both |
| 18 | Project import | Project | Import all components into `SSL_Certificate_Lifecycle` project |

---

## I. Acceptance Criteria → Tests

| Acceptance Criterion | Test |
|---------------------|------|
| New requests require approval; renewals bypass | Run orchestrator with `is_renewal=false` — confirm manual task appears. Run with `is_renewal=true` — confirm manual task skipped. |
| Private keys never in job variables or logs | Run WF-01; inspect all job variables — confirm no PEM key present, only `key_ref` path |
| Cert + key + chain deployed to all endpoints | Run WF-03 with 2 NGINX + 1 F5 endpoint; confirm all 3 show deployed in output |
| TLS verification confirms correct cert | Run `ssl_verify_tls.py` post-deploy; confirm `verified=true` and subject/SANs match |
| Failed deploy triggers rollback | Inject a bad NGINX path in WF-03; confirm rollback restores previous cert |
| Alerts fire at 30/14/7/1 days | Seed certs at each threshold in sweep; confirm `expiring_certs` output contains each |
| Auto-renewal completes before threshold | Run sweep with a cert at 29 days; confirm orchestrator child job triggered with `is_renewal=true` |
| Audit trail in job record | After full orchestrator run; inspect job variables — confirm `audit_record` contains all fields |
| All logic runs as Python IAG services | All external calls occur inside IAG service tasks; no raw HTTP tasks in workflows |
