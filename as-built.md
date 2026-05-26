# As-Built: SSL/TLS Certificate Lifecycle Management

**Date:** 2026-05-26
**Status:** Build Complete
**Project ID:** `c7f6ad7d1169759472ae0424`

---

## A. Delivery Summary

All 18 components from the approved solution design have been delivered locally and are ready for import into the Itential platform. All Python IAG services have been tested (80/80 tests passing). The build is a greenfield delivery — nothing pre-existed in the target environment.

---

## B. Delivered Components

| # | Component | File | Status | Notes |
|---|-----------|------|--------|-------|
| 1 | `ssl_secrets_client.py` | `iag/ssl/ssl_secrets_client.py` | ✅ Delivered | Vault, CyberArk, AWS SM; lazy imports for optional backends |
| 2 | `ssl_generate_csr.py` | `iag/ssl/ssl_generate_csr.py` | ✅ Delivered | RSA-2048 and ECDSA P-256; auto-prepends domain to SANs |
| 3 | `ssl_obtain_acme.py` | `iag/ssl/ssl_obtain_acme.py` | ✅ Delivered | Returns `pending_challenge` if authorizations unresolved |
| 4 | `ssl_obtain_vault_pki.py` | `iag/ssl/ssl_obtain_vault_pki.py` | ✅ Delivered | Token and AppRole auth; full chain construction |
| 5 | `ssl_deploy_nginx.py` | `iag/ssl/ssl_deploy_nginx.py` | ✅ Delivered | SSH via paramiko; sets key perms to 0o600 |
| 6 | `ssl_deploy_f5.py` | `iag/ssl/ssl_deploy_f5.py` | ✅ Delivered | iControlREST `/sys/crypto/cert` + `/key`; PATCH SSL profile |
| 7 | `ssl_verify_tls.py` | `iag/ssl/ssl_verify_tls.py` | ✅ Delivered | 60s expiry tolerance; handles both `not_valid_after_utc` and `not_valid_after` |
| 8 | `ssl_rollback.py` | `iag/ssl/ssl_rollback.py` | ✅ Delivered | Re-stores previous version as current before redeploy |
| 9 | `ssl_expiry_sweep.py` | `iag/ssl/ssl_expiry_sweep.py` | ✅ Delivered | Returns tightest (smallest) breached threshold per cert |
| 10 | Unit tests (80) | `iag/ssl/tests/` | ✅ 80/80 passing | pytest + unittest.mock; sys.modules injection for lazy imports |
| 11 | `SSL Certificate Request Form` | `ssl-request-form.json` | ✅ Delivered | 8 fields; dropdowns for key_type, ca_type, secrets_backend |
| 12 | `WF-01 Generate CSR` | `wf01-generate-csr.json` | ✅ Delivered | GatewayManager → ssl_generate_csr; outputs csr_pem + key_ref |
| 13 | `WF-02 Obtain Certificate` | `wf02-obtain-cert.json` | ✅ Delivered | Branches on ca_type; ACME and Vault PKI paths |
| 14 | `WF-03 Deploy Certificate` | `wf03-deploy-cert.json` | ✅ Delivered | Single-endpoint per invocation; deploy → verify → rollback |
| 15 | `ssl_orchestrator` | `wf04-orchestrator.json` | ✅ Delivered | Approval gate; sequences WF-01 → WF-02 → WF-03 |
| 16 | `WF-05 SSL Expiry Sweep` | `wf05-expiry-sweep.json` | ✅ Delivered | GatewayManager → ssl_expiry_sweep; returns expiring_certs |
| 17 | `SSL Certificate Lifecycle` (trigger) | `trigger-manual.json` | ✅ Delivered | Manual trigger wired to form + orchestrator |
| 18 | `SSL Expiry Sweep (Daily)` (trigger) | `trigger-scheduled.json` | ✅ Delivered | Cron `0 6 * * *` UTC |
| — | Project scaffold | `project-import.json` | ✅ Delivered | All 5 workflows + JSON form as components; stub documents |

---

## C. Deviations from Solution Design

### 1. WF-03 is single-endpoint per invocation (design implied looping)

**Design said:** "Deploy is sequential per endpoint" within a single WF-03 run.

**What was built:** WF-03 handles exactly one endpoint per job invocation. The orchestrator (`wf04-orchestrator.json`) calls WF-03 once representing the pattern. To cover multiple endpoints, the orchestrator must have one additional childJob task per endpoint — one `d4d1` call per endpoint, chained sequentially.

**Why:** Itential's `loopType` on childJob makes child variable extraction complex and harder to test independently. One-job-per-endpoint is simpler, fully testable, and makes per-endpoint rollback trivial.

**Action required:** When extending the orchestrator to N endpoints, duplicate the `d4d1 → d4d2 → d4d3` task block for each additional endpoint in `wf04-orchestrator.json`.

### 2. SANs captured as comma-separated string in form

**Design said:** `sans` as `array` input.

**What was built:** The JSON Form field `sans_input` captures a comma-separated string (Itential forms don't natively support array entry). The orchestrator needs a `makeData` or `transformation` task immediately after `workflow_start` to split `sans_input` into a `sans` array before passing to WF-01.

**Action required:** Add a `makeData` task (or JST transformation) to the orchestrator that does `sans = sans_input.split(",").map(s => s.trim())`.

### 3. project-import.json contains stub workflow documents

**Design said:** Import everything atomically.

**What was built:** `project-import.json` contains stub workflow documents (workflow_start → workflow_end only). Full task definitions live in the individual `wf0X-*.json` files. This was done to keep the import file concise and avoid duplication.

**Action required:** After importing the project, update each workflow via `PUT /automation-studio/projects/{projectId}/workflows/{uuid}` using the full task JSON from the corresponding `wf0X-*.json` file. Alternatively, merge the full task objects into `project-import.json` before importing.

### 4. ACME challenge resolution is external

**Design said (spec, out of scope):** DNS-01 or HTTP-01 challenge handled externally.

**What was built:** `ssl_obtain_acme.py` returns `{"status": "pending_challenge", "challenges": [...]}` when authorizations are pending. The calling workflow must handle this response and re-invoke with `finalize_only: true` after the challenge is resolved. The orchestrator WF-02 as currently designed does not model this two-step call.

**Action required:** If Let's Encrypt is used in production, WF-02 needs a manual task or a wait loop between the initial ACME call and finalization. For Vault PKI (internal CA), this issue does not apply.

---

## D. Test Results

```
Platform:  Python 3.9.6 / pytest 8.4.2
Test run:  2026-05-26
Result:    80 passed, 0 failed, 1 warning (urllib3/LibreSSL compatibility, non-blocking)

Coverage breakdown:
  ssl_secrets_client.py   — 17 tests  — Vault, CyberArk, AWS SM, main routing, unknown backend
  ssl_generate_csr.py     —  7 tests  — RSA-2048, ECDSA P-256, SANs, key type validation, path
  ssl_obtain_acme.py      —  6 tests  — pending challenge, finalization, account key, cert store, defaults
  ssl_obtain_vault_pki.py —  8 tests  — signing, chain, SANs, AppRole, token, TTL, path, exception
  ssl_deploy_nginx.py     —  8 tests  — deploy, paths, permissions, reload, SSH error, secrets, port
  ssl_deploy_f5.py        —  9 tests  — deploy, endpoints, profile, partition, password, REST error
  ssl_verify_tls.py       —  9 tests  — verified, domain mismatch, SAN miss, expiry tolerance, errors
  ssl_rollback.py         —  8 tests  — NGINX, F5, re-store, deploy call, failure, unknown type
  ssl_expiry_sweep.py     —  9 tests  — thresholds, days calc, filtering, total_checked, error
```

---

## E. Import Instructions (when platform is ready)

Run in this order:

```bash
# 1. Authenticate and get TOKEN

# 2. Import project scaffold
curl -s -X POST "{PLATFORM_URL}/automation-studio/projects/import" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d @project-import.json

# 3. For each workflow, update with full task definition
#    Replace {projectId} with c7f6ad7d1169759472ae0424
#    Replace {uuid} with the workflow's UUID from the IDs below

# WF-01: a9e199d2-3f46-4d12-a1b8-3e225279bdbc → wf01-generate-csr.json
# WF-02: 1c80fed4-30fd-481c-868b-5c54295b6285 → wf02-obtain-cert.json
# WF-03: 58e41bfd-1af9-4158-99ba-59f0d413f0a2 → wf03-deploy-cert.json
# WF-04: d6f69fcc-88c1-4207-87ac-b54eb08d8e97 → wf04-orchestrator.json
# WF-05: 6ea4a61c-99a8-4eac-8054-79842c65fc27 → wf05-expiry-sweep.json

# 4. Create JSON Form
curl -s -X POST "{PLATFORM_URL}/json-forms/forms" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d @ssl-request-form.json

# 5. Register IAG services
#    Copy iag/ssl/*.py to IAG service directory
#    pip install -r iag/ssl/requirements.txt on IAG host

# 6. Create Ops Manager triggers
curl -s -X POST "{PLATFORM_URL}/operations-manager/triggers" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d @trigger-manual.json

curl -s -X POST "{PLATFORM_URL}/operations-manager/triggers" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d @trigger-scheduled.json

# 7. Update project membership as needed
#    PATCH /automation-studio/projects/{projectId}/members
```

---

## F. Open Items

| # | Item | Priority | Owner |
|---|------|----------|-------|
| 1 | Add `makeData` task to orchestrator to split `sans_input` → `sans` array | High | Engineer |
| 2 | Extend orchestrator with one WF-03 childJob per endpoint beyond the first | High | Engineer |
| 3 | Merge full workflow task JSON into `project-import.json` OR update workflows post-import | High | Engineer |
| 4 | Model ACME two-step flow (pending_challenge → finalize) in WF-02 if Let's Encrypt is used | Medium | Engineer |
| 5 | Create cert index in secrets backend before first sweep run (`cert_index_path` must exist) | Medium | Operator |
| 6 | Register IAG services with the Itential platform IAG instance | High | Operator |
| 7 | Install Python packages on IAG host (`pip install -r requirements.txt`) | High | Operator |
| 8 | Update project membership after import (import sets service account as owner) | Medium | Engineer |

---

## G. File Inventory

```
ssl-certificate-lifecycle/
├── customer-spec.md              ← Approved HLD
├── feasibility.md                ← Feasibility assessment
├── solution-design.md            ← Approved solution design
├── as-built.md                   ← This document
├── README.md                     ← Setup and usage guide
├── project-import.json           ← Project scaffold (POST /automation-studio/projects/import)
├── ssl-request-form.json         ← JSON Form (POST /json-forms/forms)
├── wf01-generate-csr.json        ← WF-01 full workflow definition
├── wf02-obtain-cert.json         ← WF-02 full workflow definition
├── wf03-deploy-cert.json         ← WF-03 full workflow definition
├── wf04-orchestrator.json        ← WF-04 full workflow definition
├── wf05-expiry-sweep.json        ← WF-05 full workflow definition
├── trigger-manual.json           ← Manual Ops Manager trigger
├── trigger-scheduled.json        ← Scheduled Ops Manager trigger (daily 06:00 UTC)
└── iag/
    └── ssl/
        ├── requirements.txt
        ├── requirements-dev.txt
        ├── ssl_secrets_client.py
        ├── ssl_generate_csr.py
        ├── ssl_obtain_acme.py
        ├── ssl_obtain_vault_pki.py
        ├── ssl_deploy_nginx.py
        ├── ssl_deploy_f5.py
        ├── ssl_verify_tls.py
        ├── ssl_rollback.py
        ├── ssl_expiry_sweep.py
        └── tests/
            ├── conftest.py
            ├── test_ssl_secrets_client.py
            ├── test_ssl_generate_csr.py
            ├── test_ssl_obtain_acme.py
            ├── test_ssl_obtain_vault_pki.py
            ├── test_ssl_deploy_nginx.py
            ├── test_ssl_deploy_f5.py
            ├── test_ssl_verify_tls.py
            ├── test_ssl_rollback.py
            └── test_ssl_expiry_sweep.py
```
