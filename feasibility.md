# Feasibility Assessment: SSL/TLS Certificate Lifecycle Management

**Date:** 2026-05-26
**Environment:** Greenfield (new Itential platform, no existing assets)
**Decision:** ✅ Feasible

---

## Environment Summary

Brand-new Itential platform with no pre-existing workflows, projects, adapters, or IAG services. Everything will be built from scratch. All automation logic runs as Python IAG services — no Itential adapters are required for external systems (Vault, CyberArk, AWS SM, NGINX, F5 BIG-IP are all accessed directly from Python). The platform provides orchestration, scheduling, approval gates, and the IAG execution engine.

---

## Capabilities Assessment

| Capability | Status | Resolution |
|-----------|--------|------------|
| Python IAG service execution | ✅ Resolved | Core Itential platform feature — IAG runs Python scripts as callable services |
| JSON Form for request intake | ✅ Resolved | Built-in Itential Forms capability |
| Manual approval gate | ✅ Resolved | Built-in `manual` task type in Itential workflow engine |
| Scheduled daily trigger | ✅ Resolved | Operations Manager scheduled trigger |
| Child workflow orchestration | ✅ Resolved | `childJob` task — core platform capability |
| Audit trail via job variables | ✅ Resolved | All job variable history is retained in the Itential job record |
| Generate private keys and CSRs | ✅ Resolved | Python `cryptography` library in IAG (`ssl_generate_csr.py`) |
| Submit CSR to Let's Encrypt (ACME) | ✅ Resolved | Python `acme`/`certbot` library in IAG (`ssl_obtain_acme.py`) |
| Submit CSR to Vault PKI | ✅ Resolved | Python `hvac` library in IAG (`ssl_obtain_vault_pki.py`) |
| Store/retrieve secrets — Vault | ✅ Resolved | Python `hvac` in IAG (`ssl_secrets_client.py`) |
| Store/retrieve secrets — CyberArk | ✅ Resolved | Python `requests` to CCP/REST API in IAG (`ssl_secrets_client.py`) |
| Store/retrieve secrets — AWS SM | ✅ Resolved | Python `boto3` in IAG (`ssl_secrets_client.py`) |
| Deploy cert to NGINX | ✅ Resolved | Python `paramiko` SSH in IAG (`ssl_deploy_nginx.py`) |
| Deploy cert to F5 BIG-IP | ✅ Resolved | Python `requests` to iControlREST in IAG (`ssl_deploy_f5.py`) |
| TLS handshake verification | ✅ Resolved | Python `ssl`/`socket` standard library in IAG (`ssl_verify_tls.py`) |
| Rollback to previous cert | ✅ Resolved | Per-backend version retrieval in IAG (`ssl_rollback.py`) |
| Expiry sweep across all certs | ✅ Resolved | Python IAG service querying secrets backend (`ssl_expiry_sweep.py`) |

**No blocked capabilities. All requirements are satisfiable on a greenfield Itential platform.**

---

## Integrations Assessment

| System | Status | Notes |
|--------|--------|-------|
| HashiCorp Vault | ✅ External — no Itential adapter needed | Accessed via `hvac` Python library in IAG |
| CyberArk | ✅ External — no Itential adapter needed | Accessed via `requests` to CCP/REST API in IAG |
| AWS Secrets Manager | ✅ External — no Itential adapter needed | Accessed via `boto3` in IAG |
| Let's Encrypt (ACME) | ✅ External — no Itential adapter needed | Accessed via `acme` Python library in IAG |
| NGINX servers | ✅ External — no Itential adapter needed | Accessed via SSH (`paramiko`) in IAG |
| F5 BIG-IP | ✅ External — no Itential adapter needed | Accessed via iControlREST (`requests`) in IAG |

No Itential adapters are required. All external system access is handled inside Python IAG services. This keeps the platform dependency footprint minimal.

---

## Reuse Opportunities

None — greenfield environment. All components will be built new.

---

## Constraints & Notes

1. **IAG must be installed and reachable** — the platform's IAG instance needs Python 3.9+ and the following pip packages: `cryptography`, `acme`, `certbot`, `hvac`, `boto3`, `paramiko`, `requests`
2. **Secrets backends assumed pre-existing** — Vault cluster, CyberArk tenant, and/or AWS SM are assumed operational before the workflow runs; this use case does not provision them
3. **Let's Encrypt DNS/HTTP challenge** — DNS-01 or HTTP-01 challenge resolution is out of scope and assumed handled externally (e.g., Certbot standalone or DNS provider API). The IAG script submits the CSR and retrieves the signed cert after challenge completion.
4. **F5 iControlREST access** — F5 BIG-IP must have iControlREST enabled and accessible from the IAG host
5. **NGINX SSH access** — IAG host must have SSH connectivity to NGINX servers; SSH key stored in active secrets backend
6. **Approval gate is a blocking manual task** — if no one approves within a configurable timeout, the job will remain pending

---

## Decision

**✅ Feasible — proceed to design.**

All capabilities map directly to IAG Python services or built-in Itential platform features. No blocked dependencies. No adapters required. Build order is entirely greenfield.
