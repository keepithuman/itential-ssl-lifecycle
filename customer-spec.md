# Use Case: SSL/TLS Certificate Lifecycle Management

## 1. Problem Statement

SSL/TLS certificate management is reactive and error-prone. Teams lose track of expiration dates, scramble to renew at the last minute, and manually deploy certificates across dozens of endpoints — load balancers, web servers, reverse proxies. Expired certificates cause outages, browser warnings, and broken API integrations. There is no single source of truth for what is deployed where.

**Goal:** Automate the full certificate lifecycle — request, obtain from CA, deploy to all endpoints, verify deployment, monitor expiry, and auto-renew before expiration — eliminating certificate-related outages and manual toil. All automation logic is implemented in **Python** via IAG services.

---

## 2. High-Level Flow

```
Request  →  Obtain Cert  →  Deploy  →  Verify  →  Monitor  →  Renew
   │             │             │           │           │          │
 Validate     Generate      Push cert   Confirm    Track      Auto-renew
 domain,      CSR, submit   to NGINX    TLS        expiry     before
 SAN list,    to CA via     servers +   handshake  dates,     deadline,
 key type,    ACME/Vault    F5 BIG-IP   returns    alert on   loop back
 approval     PKI,          via Python  correct    threshold  to Obtain
              retrieve      IAG         cert +
              signed cert   scripts     full chain
              + chain                      │
                                      FAIL? → Rollback to previous cert
```

---

## 3. Phases

### Request & Validation
Collect certificate request details via a JSON form: domain name(s), Subject Alternative Names (SANs), key type (RSA-2048 default, ECDSA P-256 option), and target endpoints. Validate the requestor is authorized for those domains. **Wait for manual approval before proceeding** (new requests only; auto-renewals bypass approval).

### Obtain Certificate
A Python IAG script generates the private key and CSR using the `cryptography` library. The CSR is submitted to the appropriate CA:
- **Public-facing services:** Let's Encrypt via ACME protocol (`acme` + `certbot` libraries)
- **Internal services:** HashiCorp Vault PKI engine via `hvac`

The signed certificate and full chain are retrieved and stored in the configured secrets backend (HashiCorp Vault, CyberArk, or AWS Secrets Manager) via a shared Python abstraction layer (`ssl_secrets_client.py`). The private key never leaves the secrets backend after initial storage. If CA issuance fails, **alert the requestor and stop**.

### Deploy
A Python IAG script retrieves the certificate and chain from Vault (key is retrieved only at deploy time) and pushes to each target endpoint:
- **NGINX web servers:** via SSH — writes cert/key/chain to configured paths, reloads service
- **F5 BIG-IP:** via iControlREST API — uploads cert and key to `/mgmt/tm/sys/file/ssl-cert` and `/mgmt/tm/sys/file/ssl-key`, updates the SSL profile

Deploy is sequential per endpoint. If deployment to any endpoint fails, **rollback that endpoint to the previous certificate** (stored in Vault as a versioned secret).

### Verify
A Python IAG script performs a TLS handshake against each endpoint using the `ssl` standard library and confirms:
- Correct certificate is served (subject + SANs match)
- Full chain is valid and complete
- Expiration date matches the newly issued cert
- No protocol errors

If verification fails: retry deployment once, then escalate via alert.

### Monitor & Renew
The expiration date is recorded after each successful deployment. A scheduled workflow checks all tracked certificates daily. Alerts fire at **30, 14, 7, and 1 day** thresholds. At **30 days**, auto-renewal is triggered automatically — loops back to Obtain with the same parameters, bypassing the approval gate.

---

## 4. Key Design Decisions

| Decision | Choice | Rationale |
|----------|--------|-----------|
| Implementation language | Python via IAG | Team preference; rich ecosystem (`cryptography`, `acme`, `hvac`, `ssl`) |
| Public CA | Let's Encrypt via ACME | Free, widely trusted, automated renewal protocol, 90-day cert cycle encourages automation |
| Internal CA | HashiCorp Vault PKI engine | Industry-standard secrets + PKI in one system; avoids running separate CA infra |
| Secrets store | Multi-vendor: HashiCorp Vault, CyberArk, AWS Secrets Manager | Pluggable backend; team selects per environment; all accessed via Python abstraction layer |
| Default key type | RSA-2048 | Universal compatibility; ECDSA P-256 available for modern endpoints |
| Endpoint coverage | NGINX + F5 BIG-IP | Most common web server + enterprise LB combination |
| Approval gate | Required for new requests; bypassed for renewals | Human oversight on new issuance; renewals are routine and time-sensitive |
| Renewal threshold | 30 days (auto-renew trigger); 14/7/1 day alerts | Let's Encrypt best practice; sufficient lead time for manual fallback |
| Rollback mechanism | Previous cert version retrieved from secrets backend (Vault KV v2 versioning, CyberArk account history, AWS SM version stages) | Zero-downtime rollback without storing cert files locally; each backend supports versioned retrieval |
| TLS verification | Python `ssl` + `socket` handshake | No external dependencies; validates what the endpoint actually serves |

---

## 5. Scope

**In scope:**
- Certificate request intake via JSON form
- CSR and private key generation (Python `cryptography` library)
- CA submission via ACME (Let's Encrypt) and HashiCorp Vault PKI
- Multi-vendor secrets storage: HashiCorp Vault KV v2, CyberArk (CCP/REST API), AWS Secrets Manager — selected per deployment via `secrets_backend` parameter
- Deployment to NGINX web servers and F5 BIG-IP load balancers
- TLS handshake verification per endpoint
- Rollback to previous cert on failed deployment
- Expiry monitoring with alerts at 30/14/7/1-day thresholds
- Auto-renewal at 30-day threshold
- Full audit trail (all actions recorded as workflow job variables)
- Scheduled daily expiry sweep

**Out of scope:**
- CA infrastructure setup (Vault cluster provisioning, Let's Encrypt account registration — assumed pre-existing)
- DNS validation for Let's Encrypt (assumed HTTP-01 or DNS-01 challenge handled externally, or delegated to Certbot)
- Client certificates / mTLS provisioning
- Code signing certificates
- WAF certificate deployment (not in initial scope; add in future sprint)
- Certificate pinning policy management

---

## 6. Risks & Mitigations

| Risk | Impact | Mitigation |
|------|--------|------------|
| CA issuance delayed or rejected | Service runs on expiring cert | 30-day lead time; manual alert at 14/7/1 day if auto-renew fails |
| Deployment fails on a subset of endpoints | Inconsistent certs across infrastructure | Per-endpoint rollback; retry once before escalating |
| Private key exposed in logs | Security breach | Keys retrieved from Vault at deploy time only; never printed or stored in job variables |
| Auto-renewal loop fails silently | Certificate expires unnoticed | Multi-threshold alerting; daily scheduled sweep independent of renewal logic |
| NGINX reload fails after cert write | Endpoint serves old or broken cert | Verify step detects mismatch; rollback triggered automatically |

---

## 7. Requirements

### Capabilities

| Capability | Implementation | Required |
|-----------|---------------|----------|
| Generate private keys and CSRs | Python `cryptography` library via IAG | Yes |
| Submit CSR to Let's Encrypt | Python `acme` client via IAG | Conditional (public certs) |
| Submit CSR to Vault PKI | Python `hvac` client via IAG | Conditional (internal certs) |
| Store/retrieve secrets (Vault) | HashiCorp Vault KV v2 via `hvac` | Conditional (if Vault backend) |
| Store/retrieve secrets (CyberArk) | CyberArk CCP/REST API via `requests` | Conditional (if CyberArk backend) |
| Store/retrieve secrets (AWS SM) | AWS Secrets Manager via `boto3` | Conditional (if AWS backend) |
| Deploy cert to NGINX | Python SSH script via IAG | Yes |
| Deploy cert to F5 BIG-IP | Python iControlREST calls via IAG | Yes |
| TLS handshake verification | Python `ssl`/`socket` via IAG | Yes |
| Schedule daily expiry sweep | Itential scheduled trigger | Yes |
| Rollback to previous cert | Vault KV v2 version retrieval | Yes |
| Approval gate | Itential JSON form + manual approval task | Yes (new requests) |

### External System Integrations

| System | Purpose | Auth Method |
|--------|---------|-------------|
| HashiCorp Vault | Secrets storage, PKI engine, versioned rollback | AppRole or Token |
| CyberArk | Secrets storage, versioned retrieval via CCP or REST API | OAuth2 or CCP client cert |
| AWS Secrets Manager | Secrets storage, version stages (AWSCURRENT/AWSPREVIOUS) for rollback | IAM role (preferred) or access key |
| Let's Encrypt (ACME) | Public certificate issuance | ACME account key (stored in active secrets backend) |
| NGINX servers | Certificate deployment | SSH key (stored in active secrets backend) |
| F5 BIG-IP | Certificate deployment | Basic auth or token (stored in active secrets backend) |

---

## 8. Batch Strategy

| Strategy | Behavior | When to Use |
|----------|----------|-------------|
| Per-certificate | One certificate lifecycle at a time | Default for new requests |
| Rolling endpoints | Deploy to one endpoint at a time, verify before next | All deployments (prevents full outage on failure) |
| Bulk renewal sweep | Check all tracked certs; renew those within threshold | Daily scheduled job |

---

## 9. Acceptance Criteria

1. New certificate requests require approval before the CA is contacted; auto-renewals bypass approval
2. Private keys are generated and stored in Vault; they are never written to workflow job variables or logs
3. Certificate, key, and full chain are successfully deployed to all specified NGINX and F5 endpoints
4. TLS handshake verification confirms the correct certificate is served on every endpoint after deployment
5. Failed deployment triggers rollback to the Vault-versioned previous certificate on the affected endpoint
6. Expiry monitoring alerts fire at 30, 14, 7, and 1 day before expiration
7. Auto-renewal completes and deploys a new certificate before the 30-day threshold expires
8. Audit trail is captured in the Itential job record: request details, issuance timestamp, deployed endpoints, verification results, renewal history
9. All automation logic runs as Python IAG services callable from Itential workflows

---

## 10. Python IAG Services (planned)

| Service | Description |
|---------|-------------|
| `ssl_secrets_client.py` | Shared abstraction layer; routes store/retrieve/rollback calls to Vault, CyberArk, or AWS SM based on `secrets_backend` input parameter |
| `ssl_generate_csr.py` | Generate RSA-2048 or ECDSA P-256 private key + CSR; store key via secrets client |
| `ssl_obtain_acme.py` | Submit CSR to Let's Encrypt via ACME; retrieve signed cert + chain; store via secrets client |
| `ssl_obtain_vault_pki.py` | Submit CSR to Vault PKI engine; retrieve signed cert + chain; store via secrets client |
| `ssl_deploy_nginx.py` | Retrieve cert/key via secrets client; write to NGINX paths; reload service |
| `ssl_deploy_f5.py` | Retrieve cert/key via secrets client; upload to F5 via iControlREST; update SSL profile |
| `ssl_verify_tls.py` | Perform TLS handshake against endpoint; validate cert subject, SANs, chain, expiry |
| `ssl_rollback.py` | Retrieve previous cert version via secrets client (Vault KV v2 version, CyberArk history, AWS SM AWSPREVIOUS stage); redeploy to specified endpoint |
| `ssl_expiry_sweep.py` | Query all tracked certs across configured secrets backend; return those within alert/renewal thresholds |
