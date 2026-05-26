import json
import sys

import ssl_secrets_client
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PrivateFormat,
    NoEncryption,
)
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes


def generate_csr(params):
    domain = params["domain"]
    sans = list(params.get("sans", []))
    key_type = params.get("key_type", "rsa2048")
    secrets_backend = params["secrets_backend"]
    backend_config = params["backend_config"]
    secret_path_prefix = params["secret_path_prefix"]

    if key_type == "rsa2048":
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    elif key_type == "ecdsa_p256":
        key = ec.generate_private_key(ec.SECP256R1())
    else:
        raise ValueError(f"Unsupported key_type: {key_type}")

    key_pem_bytes = key.private_bytes(Encoding.PEM, PrivateFormat.TraditionalOpenSSL, NoEncryption())
    key_pem_str = key_pem_bytes.decode("utf-8")

    if domain not in sans:
        sans.insert(0, domain)

    csr_builder = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domain)]))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]),
            critical=False,
        )
    )

    if key_type == "rsa2048":
        csr = csr_builder.sign(key, hashes.SHA256())
    else:
        csr = csr_builder.sign(key, hashes.SHA256())

    csr_pem_str = csr.public_bytes(Encoding.PEM).decode("utf-8")

    key_path = f"{secret_path_prefix}/{domain}/private_key"
    ssl_secrets_client.store(key_path, {"private_key_pem": key_pem_str}, secrets_backend, backend_config)

    return {"status": "success", "csr_pem": csr_pem_str, "key_ref": key_path, "domain": domain}


def main(params):
    return generate_csr(params)


if __name__ == "__main__":
    params = json.loads(sys.stdin.read())
    result = main(params)
    print(json.dumps(result))
