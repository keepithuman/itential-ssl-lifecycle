# SSL/TLS Certificate Lifecycle Management

This use case automates the full lifecycle of SSL/TLS certificates — from CSR generation and ACME/Vault PKI issuance through deployment, verification, scheduled expiry sweeps, and rollback — running on the Itential Platform. Python IAG services implement all cryptographic and network operations, while Itential workflows orchestrate sequencing, error handling, and notification. External integrations include HashiCorp Vault, CyberArk, AWS Secrets Manager (secrets backends), Let's Encrypt/ACME CAs, internal PKI via Vault PKI secrets engine, nginx web servers over SSH, and F5 BIG-IP load balancers via the iControl REST API.

## Architecture

Two layers: Itential workflows own orchestration, branching, and alerting; Python IAG services own all external I/O (SSH, HTTPS, TLS handshakes, secrets vault calls).

```
Itential Workflow Engine
  └── ssl_orchestrator
        ├── WF-01: Generate CSR     → ssl_generate_csr.py (IAG)
        ├── WF-02: Obtain Cert      → ssl_obtain_acme.py / ssl_obtain_vault_pki.py (IAG)
        ├── WF-03: Deploy & Verify  → ssl_deploy_nginx.py / ssl_deploy_f5.py / ssl_verify_tls.py (IAG)
        └── On failure              → ssl_rollback.py (IAG)

ssl_expiry_sweep (scheduled daily)
  └── ssl_expiry_sweep.py (IAG) → triggers ssl_orchestrator for renewals
```

## Secrets Backends

| Backend | Library | Auth | Rollback |
|---------|---------|------|----------|
| HashiCorp Vault | hvac | AppRole or Token | KV v2 versioning |
| CyberArk | requests | OAuth2 or CCP client cert | Account history |
| AWS Secrets Manager | boto3 | IAM role or access key | AWSPREVIOUS stage |

## IAG Services

| Service | Description | Key Inputs | Key Outputs |
|---------|-------------|------------|-------------|
| `ssl_generate_csr.py` | Generate RSA or ECDSA private key, build CSR, store key in secrets backend | `domain`, `sans`, `key_type`, `secret_path_prefix`, `secrets_backend`, `backend_config` | `csr_pem`, `key_ref`, `status` |
| `ssl_obtain_acme.py` | Submit CSR to ACME CA (Let's Encrypt), complete HTTP-01 challenge, retrieve signed cert | `csr_pem`, `domain`, `acme_directory_url`, `account_key_ref`, `secrets_backend`, `backend_config` | `cert_ref`, `expires_at`, `status` |
| `ssl_obtain_vault_pki.py` | Issue certificate from Vault PKI secrets engine using CSR | `csr_pem`, `domain`, `vault_pki_mount`, `vault_role`, `secrets_backend`, `backend_config` | `cert_ref`, `expires_at`, `status` |
| `ssl_deploy_nginx.py` | SSH to nginx host, write cert/key/chain files, reload nginx | `host`, `ssh_user`, `ssh_key_ref`, `cert_ref`, `key_ref`, `cert_path`, `key_path`, `chain_path`, `secrets_backend`, `backend_config` | `deployed`, `reload_status`, `status` |
| `ssl_deploy_f5.py` | Install cert and key on F5 BIG-IP via iControl REST, update SSL client profile | `f5_host`, `f5_user`, `f5_pass_ref`, `cert_ref`, `key_ref`, `cert_name`, `ssl_profile_name`, `secrets_backend`, `backend_config` | `deployed`, `profile_updated`, `status` |
| `ssl_verify_tls.py` | Open TLS handshake to endpoint, check cert CN/SANs, expiry, and chain trust | `host`, `port`, `expected_domain`, `min_days_remaining` | `valid`, `expires_at`, `days_remaining`, `status` |
| `ssl_rollback.py` | Retrieve previous cert/key version from secrets backend, re-store as current, redeploy to endpoint | `endpoint_type`, `endpoint_config`, `cert_path_prefix`, `domain`, `secrets_backend`, `backend_config` | `rolled_back`, `version_restored`, `endpoint_type`, `host`, `status` |
| `ssl_expiry_sweep.py` | Query cert index in secrets backend, calculate days remaining for each cert, return those breaching alert thresholds | `cert_index_path`, `alert_thresholds`, `secrets_backend`, `backend_config` | `total_checked`, `expiring_certs[]` with `days_remaining`, `threshold_breached`, `needs_renewal` |
| `ssl_secrets_client.py` | Shared library: store, retrieve, and rollback secrets across Vault, CyberArk, and AWS Secrets Manager | `secret_path`, `secret_data`, `secrets_backend`, `backend_config` | `status`, `secret_data`, `version` |

## Python Requirements

```bash
pip install -r iag/ssl/requirements.txt
```

| Package | Purpose |
|---------|---------|
| `cryptography>=41.0.0` | RSA/ECDSA key generation, CSR building, cert parsing |
| `acme>=2.7.0` | ACME protocol client for Let's Encrypt certificate issuance |
| `josepy>=1.13.0` | JOSE/JWK primitives required by the acme library |
| `hvac>=1.2.1` | HashiCorp Vault KV v2 client (store, retrieve, version rollback) |
| `boto3>=1.34.0` | AWS Secrets Manager client (store, retrieve, AWSPREVIOUS rollback) |
| `paramiko>=3.4.0` | SSH client for nginx cert/key file deployment and nginx reload |
| `requests>=2.31.0` | F5 iControl REST API calls and CyberArk CCP/REST API calls |
| `certbot>=2.7.0` | ACME challenge utilities used by ssl_obtain_acme |

## Running Tests

```bash
cd iag/ssl
pip install -r requirements-dev.txt
pytest tests/ -v --cov=. --cov-report=term-missing
```

## Configuration

Example JSON input for the main orchestrator workflow:

```json
{
  "domain": "api.example.com",
  "sans": ["api.example.com", "api-v2.example.com"],
  "key_type": "rsa2048",
  "ca_type": "acme",
  "secrets_backend": "vault",
  "backend_config": {
    "url": "https://vault.example.com",
    "token": "s.XXXX",
    "mount": "secret"
  },
  "endpoints": [
    {"type": "nginx", "host": "web01.example.com", "ssh_user": "deploy",
     "ssh_key_ref": "ssl/keys/deploy-key", "cert_path": "/etc/ssl/certs/api.crt",
     "key_path": "/etc/ssl/private/api.key", "chain_path": "/etc/ssl/certs/api-chain.crt"},
    {"type": "f5", "f5_host": "bigip.example.com", "f5_user": "admin",
     "f5_pass_ref": "ssl/keys/f5-admin", "cert_name": "api.example.com",
     "ssl_profile_name": "api-ssl-profile"}
  ],
  "is_renewal": false
}
```

## Delivery Artifacts

| Artifact | File | Status |
|----------|------|--------|
| High-Level Design | `customer-spec.md` | Complete |
| Feasibility Assessment | `feasibility.md` | Complete |
| Solution Design / LLD | `solution-design.md` | Complete |
| As-Built Record | `as-built.md` | Pending build completion |
