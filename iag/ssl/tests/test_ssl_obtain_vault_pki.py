import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from unittest.mock import MagicMock

if "hvac" not in sys.modules:
    sys.modules["hvac"] = MagicMock()

import datetime
import pytest
from unittest.mock import patch, call
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes

from ssl_obtain_vault_pki import obtain_vault_pki


def _make_cert_pem(domain="example.com"):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domain)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(Encoding.PEM).decode()


CERT_PEM = _make_cert_pem()
CA_PEM = _make_cert_pem("ca.example.com")

BASE_PARAMS = {
    "csr_pem": "-----BEGIN CERTIFICATE REQUEST-----\nFAKE\n-----END CERTIFICATE REQUEST-----",
    "vault_url": "http://vault:8200",
    "vault_token": "test-token",
    "vault_pki_mount": "pki",
    "vault_pki_role": "server",
    "domain": "example.com",
    "sans": ["www.example.com"],
    "ttl": "8760h",
    "secrets_backend": "vault",
    "backend_config": {"url": "http://vault:8200", "token": "test-token"},
    "cert_path_prefix": "ssl/certs",
}


def _params(**overrides):
    p = dict(BASE_PARAMS)
    p.update(overrides)
    return p


def _mock_hvac_sign_response(cert=CERT_PEM, ca=CA_PEM):
    return {"data": {"certificate": cert, "issuing_ca": ca, "ca_chain": [ca]}}


@patch("ssl_obtain_vault_pki.ssl_secrets_client")
@patch("ssl_obtain_vault_pki.hvac")
def test_successful_cert_signing(mock_hvac, mock_secrets):
    mock_client = MagicMock()
    mock_hvac.Client.return_value = mock_client
    mock_client.secrets.pki.sign_certificate.return_value = _mock_hvac_sign_response()
    mock_secrets.store.return_value = {"status": "success", "version": "v1"}

    result = obtain_vault_pki(_params())

    assert result["status"] == "success"
    assert "cert_ref" in result
    assert "expires_at" in result


@patch("ssl_obtain_vault_pki.ssl_secrets_client")
@patch("ssl_obtain_vault_pki.hvac")
def test_full_chain_built_correctly(mock_hvac, mock_secrets):
    mock_client = MagicMock()
    mock_hvac.Client.return_value = mock_client
    mock_client.secrets.pki.sign_certificate.return_value = _mock_hvac_sign_response()
    mock_secrets.store.return_value = {"status": "success", "version": "v1"}

    obtain_vault_pki(_params())

    stored_data = mock_secrets.store.call_args[0][1]
    chain_pem = stored_data["chain_pem"]
    assert CERT_PEM.strip() in chain_pem
    assert CA_PEM.strip() in chain_pem


@patch("ssl_obtain_vault_pki.ssl_secrets_client")
@patch("ssl_obtain_vault_pki.hvac")
def test_sans_passed_as_comma_separated_string(mock_hvac, mock_secrets):
    mock_client = MagicMock()
    mock_hvac.Client.return_value = mock_client
    mock_client.secrets.pki.sign_certificate.return_value = _mock_hvac_sign_response()
    mock_secrets.store.return_value = {"status": "success", "version": "v1"}

    obtain_vault_pki(_params(sans=["a.com", "b.com"]))

    call_kwargs = mock_client.secrets.pki.sign_certificate.call_args[1]
    assert call_kwargs["alt_names"] == "a.com,b.com"


@patch("ssl_obtain_vault_pki.ssl_secrets_client")
@patch("ssl_obtain_vault_pki.hvac")
def test_approle_auth_used_when_role_id_present(mock_hvac, mock_secrets):
    mock_client = MagicMock()
    mock_hvac.Client.return_value = mock_client
    mock_client.secrets.pki.sign_certificate.return_value = _mock_hvac_sign_response()
    mock_secrets.store.return_value = {"status": "success", "version": "v1"}

    p = _params()
    p.pop("vault_token", None)
    p["vault_role_id"] = "my-role-id"
    p["vault_secret_id"] = "my-secret-id"
    obtain_vault_pki(p)

    mock_client.auth.approle.login.assert_called_once_with(
        role_id="my-role-id",
        secret_id="my-secret-id",
    )


@patch("ssl_obtain_vault_pki.ssl_secrets_client")
@patch("ssl_obtain_vault_pki.hvac")
def test_token_auth_used_when_token_present(mock_hvac, mock_secrets):
    mock_client = MagicMock()
    mock_hvac.Client.return_value = mock_client
    mock_client.secrets.pki.sign_certificate.return_value = _mock_hvac_sign_response()
    mock_secrets.store.return_value = {"status": "success", "version": "v1"}

    obtain_vault_pki(_params(vault_token="my-vault-token"))

    assert mock_client.token == "my-vault-token"
    mock_client.auth.approle.login.assert_not_called()


@patch("ssl_obtain_vault_pki.ssl_secrets_client")
@patch("ssl_obtain_vault_pki.hvac")
def test_custom_ttl_passed_through(mock_hvac, mock_secrets):
    mock_client = MagicMock()
    mock_hvac.Client.return_value = mock_client
    mock_client.secrets.pki.sign_certificate.return_value = _mock_hvac_sign_response()
    mock_secrets.store.return_value = {"status": "success", "version": "v1"}

    obtain_vault_pki(_params(ttl="2160h"))

    call_kwargs = mock_client.secrets.pki.sign_certificate.call_args[1]
    assert call_kwargs["ttl"] == "2160h"


@patch("ssl_obtain_vault_pki.ssl_secrets_client")
@patch("ssl_obtain_vault_pki.hvac")
def test_cert_stored_at_correct_path(mock_hvac, mock_secrets):
    mock_client = MagicMock()
    mock_hvac.Client.return_value = mock_client
    mock_client.secrets.pki.sign_certificate.return_value = _mock_hvac_sign_response()
    mock_secrets.store.return_value = {"status": "success", "version": "v1"}

    obtain_vault_pki(_params(cert_path_prefix="ssl/certs", domain="example.com"))

    stored_path = mock_secrets.store.call_args[0][0]
    assert stored_path == "ssl/certs/example.com/cert"


@patch("ssl_obtain_vault_pki.ssl_secrets_client")
@patch("ssl_obtain_vault_pki.hvac")
def test_hvac_exception_propagates(mock_hvac, mock_secrets):
    mock_client = MagicMock()
    mock_hvac.Client.return_value = mock_client
    mock_client.secrets.pki.sign_certificate.side_effect = Exception("Vault PKI unreachable")

    with pytest.raises(Exception, match="Vault PKI unreachable"):
        obtain_vault_pki(_params())
