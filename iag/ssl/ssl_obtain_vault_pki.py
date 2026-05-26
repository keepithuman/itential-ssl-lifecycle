import json
import sys

import hvac
import ssl_secrets_client
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding


def obtain_vault_pki(params):
    csr_pem = params["csr_pem"]
    vault_url = params["vault_url"]
    vault_pki_mount = params["vault_pki_mount"]
    vault_pki_role = params["vault_pki_role"]
    domain = params["domain"]
    sans = params.get("sans", [])
    ttl = params.get("ttl", "8760h")
    secrets_backend = params["secrets_backend"]
    backend_config = params["backend_config"]
    cert_path_prefix = params["cert_path_prefix"]

    client = hvac.Client(url=vault_url)

    if "vault_role_id" in params:
        client.auth.approle.login(
            role_id=params["vault_role_id"],
            secret_id=params.get("vault_secret_id", ""),
        )
    else:
        client.token = params["vault_token"]

    response = client.secrets.pki.sign_certificate(
        name=vault_pki_role,
        csr=csr_pem,
        common_name=domain,
        alt_names=",".join(sans),
        ttl=ttl,
        mount_point=vault_pki_mount,
    )

    data = response["data"]
    certificate = data["certificate"]
    issuing_ca = data["issuing_ca"]

    full_chain_pem = certificate + "\n" + issuing_ca

    cert_obj = x509.load_pem_x509_certificate(certificate.strip().encode())
    expires_at_iso = cert_obj.not_valid_after_utc.isoformat()

    cert_path = f"{cert_path_prefix}/{domain}/cert"
    ssl_secrets_client.store(
        cert_path,
        {"cert_pem": certificate, "chain_pem": full_chain_pem, "expires_at": expires_at_iso},
        secrets_backend,
        backend_config,
    )

    return {
        "status": "success",
        "cert_ref": cert_path,
        "expires_at": expires_at_iso,
        "domain": domain,
    }


def main(params):
    return obtain_vault_pki(params)


if __name__ == "__main__":
    params = json.loads(sys.stdin.read())
    result = main(params)
    print(json.dumps(result))
