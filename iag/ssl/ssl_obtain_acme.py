import json
import sys

import acme.client
import acme.challenges
import josepy
import ssl_secrets_client
from cryptography import x509
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from cryptography.hazmat.primitives.asymmetric import rsa, ec

DEFAULT_ACME_DIRECTORY = "https://acme-v02.api.letsencrypt.org/directory"


def _build_josepy_key(account_key):
    if isinstance(account_key, rsa.RSAPrivateKey):
        return josepy.JWKRSA(key=account_key)
    return josepy.JWKEC(key=account_key)


def _pending_challenges(order):
    challenges = []
    for authz in order.authorizations:
        if authz.body.status.name != "valid":
            for combo in authz.body.challenges:
                challenges.append({
                    "domain": authz.body.identifier.value,
                    "type": type(combo.chall).__name__,
                    "token": combo.chall.token.decode("utf-8") if hasattr(combo.chall, "token") else None,
                })
    return challenges


def obtain_acme(params):
    csr_pem = params["csr_pem"]
    directory_url = params.get("acme_directory_url", DEFAULT_ACME_DIRECTORY)
    acme_account_key_ref = params["acme_account_key_ref"]
    domains = params["domains"]
    secrets_backend = params["secrets_backend"]
    backend_config = params["backend_config"]
    cert_path_prefix = params["cert_path_prefix"]
    finalize_only = params.get("finalize_only", False)

    retrieved = ssl_secrets_client.retrieve(acme_account_key_ref, secrets_backend, backend_config)
    key_pem = retrieved["secret_data"]["private_key_pem"]
    account_key = load_pem_private_key(key_pem.encode(), password=None)
    jwk = _build_josepy_key(account_key)

    net = acme.client.ClientNetwork(jwk)
    directory = acme.client.ClientV2.from_url(directory_url, net)
    client = acme.client.ClientV2(directory, net)

    if finalize_only:
        order_url = params["order_url"]
        order = client.poll_and_finalize(order_url, deadline=None)
    else:
        order = client.new_order(csr_pem.encode())
        pending = _pending_challenges(order)
        if pending:
            return {
                "status": "pending_challenge",
                "order_url": order.url,
                "challenges": pending,
            }
        order = client.poll_and_finalize(order)

    fullchain_pem = order.fullchain_pem
    cert_pem = fullchain_pem.split("-----END CERTIFICATE-----")[0] + "-----END CERTIFICATE-----"
    chain_pem = "-----BEGIN CERTIFICATE-----".join(fullchain_pem.split("-----BEGIN CERTIFICATE-----")[2:])
    if chain_pem:
        chain_pem = "-----BEGIN CERTIFICATE-----" + chain_pem

    cert_obj = x509.load_pem_x509_certificate(cert_pem.strip().encode())
    expires_at_iso = cert_obj.not_valid_after_utc.isoformat()

    cert_path = f"{cert_path_prefix}/{domains[0]}/cert"
    ssl_secrets_client.store(
        cert_path,
        {"cert_pem": cert_pem, "chain_pem": chain_pem, "expires_at": expires_at_iso},
        secrets_backend,
        backend_config,
    )

    return {
        "status": "success",
        "cert_ref": cert_path,
        "expires_at": expires_at_iso,
        "domain": domains[0],
    }


def main(params):
    return obtain_acme(params)


if __name__ == "__main__":
    params = json.loads(sys.stdin.read())
    result = main(params)
    print(json.dumps(result))
