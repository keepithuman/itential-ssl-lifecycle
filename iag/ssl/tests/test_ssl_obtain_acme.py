import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from unittest.mock import MagicMock

for _mod in ("acme", "acme.client", "acme.challenges", "josepy"):
    if _mod not in sys.modules:
        sys.modules[_mod] = MagicMock()

import pytest
from unittest.mock import patch, call
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption

from ssl_obtain_acme import obtain_acme, DEFAULT_ACME_DIRECTORY


def _make_rsa_key_pem():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(Encoding.PEM, PrivateFormat.TraditionalOpenSSL, NoEncryption()).decode()


def _make_cert_pem():
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes
    import datetime
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.com")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=90))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(Encoding.PEM).decode()


BASE_PARAMS = {
    "csr_pem": "-----BEGIN CERTIFICATE REQUEST-----\nFAKE\n-----END CERTIFICATE REQUEST-----",
    "acme_account_key_ref": "ssl/acme/account_key",
    "domains": ["example.com"],
    "secrets_backend": "vault",
    "backend_config": {"url": "http://vault:8200", "token": "test-token"},
    "cert_path_prefix": "ssl/certs",
}


def _params(**overrides):
    p = dict(BASE_PARAMS)
    p.update(overrides)
    return p


def _mock_pending_order():
    mock_chall = MagicMock()
    mock_chall.chall.token = b"testtoken"
    mock_chall.chall.__class__.__name__ = "HTTP01"

    mock_authz_body = MagicMock()
    mock_authz_body.status.name = "pending"
    mock_authz_body.identifier.value = "example.com"
    mock_authz_body.challenges = [mock_chall]

    mock_authz = MagicMock()
    mock_authz.body = mock_authz_body

    mock_order = MagicMock()
    mock_order.authorizations = [mock_authz]
    mock_order.url = "https://acme-v02.api.letsencrypt.org/acme/order/12345"
    return mock_order


@patch("ssl_obtain_acme.ssl_secrets_client")
@patch("ssl_obtain_acme.acme")
@patch("ssl_obtain_acme.josepy")
def test_returns_pending_challenge_when_order_has_pending_authorizations(mock_josepy, mock_acme, mock_secrets):
    key_pem = _make_rsa_key_pem()
    mock_secrets.retrieve.return_value = {"status": "success", "secret_data": {"private_key_pem": key_pem}, "version": "v1"}

    mock_client_instance = MagicMock()
    mock_acme.client.ClientV2.from_url.return_value = MagicMock()
    mock_acme.client.ClientV2.return_value = mock_client_instance
    mock_client_instance.new_order.return_value = _mock_pending_order()

    result = obtain_acme(_params())

    assert result["status"] == "pending_challenge"
    assert "order_url" in result
    assert isinstance(result["challenges"], list)
    assert len(result["challenges"]) > 0


@patch("ssl_obtain_acme.ssl_secrets_client")
@patch("ssl_obtain_acme.acme")
@patch("ssl_obtain_acme.josepy")
def test_returns_success_after_finalization(mock_josepy, mock_acme, mock_secrets):
    key_pem = _make_rsa_key_pem()
    mock_secrets.retrieve.return_value = {"status": "success", "secret_data": {"private_key_pem": key_pem}, "version": "v1"}
    mock_secrets.store.return_value = {"status": "success", "version": "v1"}

    cert_pem = _make_cert_pem()
    mock_finalized_order = MagicMock()
    mock_finalized_order.fullchain_pem = cert_pem

    mock_client_instance = MagicMock()
    mock_acme.client.ClientV2.from_url.return_value = MagicMock()
    mock_acme.client.ClientV2.return_value = mock_client_instance

    valid_authz_body = MagicMock()
    valid_authz_body.status.name = "valid"
    valid_authz = MagicMock()
    valid_authz.body = valid_authz_body
    valid_order = MagicMock()
    valid_order.authorizations = [valid_authz]
    mock_client_instance.new_order.return_value = valid_order
    mock_client_instance.poll_and_finalize.return_value = mock_finalized_order

    result = obtain_acme(_params())

    assert result["status"] == "success"
    assert "cert_ref" in result
    assert "expires_at" in result


@patch("ssl_obtain_acme.ssl_secrets_client")
@patch("ssl_obtain_acme.acme")
@patch("ssl_obtain_acme.josepy")
def test_account_key_retrieved_from_secrets_backend(mock_josepy, mock_acme, mock_secrets):
    key_pem = _make_rsa_key_pem()
    mock_secrets.retrieve.return_value = {"status": "success", "secret_data": {"private_key_pem": key_pem}, "version": "v1"}

    mock_client_instance = MagicMock()
    mock_acme.client.ClientV2.from_url.return_value = MagicMock()
    mock_acme.client.ClientV2.return_value = mock_client_instance
    mock_client_instance.new_order.return_value = _mock_pending_order()

    obtain_acme(_params(acme_account_key_ref="ssl/acme/account_key"))

    mock_secrets.retrieve.assert_called_once()
    assert mock_secrets.retrieve.call_args[0][0] == "ssl/acme/account_key"


@patch("ssl_obtain_acme.ssl_secrets_client")
@patch("ssl_obtain_acme.acme")
@patch("ssl_obtain_acme.josepy")
def test_cert_stored_in_secrets_backend(mock_josepy, mock_acme, mock_secrets):
    key_pem = _make_rsa_key_pem()
    mock_secrets.retrieve.return_value = {"status": "success", "secret_data": {"private_key_pem": key_pem}, "version": "v1"}
    mock_secrets.store.return_value = {"status": "success", "version": "v1"}

    cert_pem = _make_cert_pem()
    mock_finalized_order = MagicMock()
    mock_finalized_order.fullchain_pem = cert_pem

    mock_client_instance = MagicMock()
    mock_acme.client.ClientV2.from_url.return_value = MagicMock()
    mock_acme.client.ClientV2.return_value = mock_client_instance

    valid_authz_body = MagicMock()
    valid_authz_body.status.name = "valid"
    valid_authz = MagicMock()
    valid_authz.body = valid_authz_body
    valid_order = MagicMock()
    valid_order.authorizations = [valid_authz]
    mock_client_instance.new_order.return_value = valid_order
    mock_client_instance.poll_and_finalize.return_value = mock_finalized_order

    obtain_acme(_params(cert_path_prefix="ssl/certs", domains=["example.com"]))

    mock_secrets.store.assert_called_once()
    stored_path = mock_secrets.store.call_args[0][0]
    assert stored_path == "ssl/certs/example.com/cert"
    stored_data = mock_secrets.store.call_args[0][1]
    assert "cert_pem" in stored_data
    assert "expires_at" in stored_data


@patch("ssl_obtain_acme.ssl_secrets_client")
@patch("ssl_obtain_acme.acme")
@patch("ssl_obtain_acme.josepy")
def test_directory_url_defaults_to_production_le(mock_josepy, mock_acme, mock_secrets):
    key_pem = _make_rsa_key_pem()
    mock_secrets.retrieve.return_value = {"status": "success", "secret_data": {"private_key_pem": key_pem}, "version": "v1"}

    mock_client_instance = MagicMock()
    mock_acme.client.ClientV2.from_url.return_value = MagicMock()
    mock_acme.client.ClientV2.return_value = mock_client_instance
    mock_client_instance.new_order.return_value = _mock_pending_order()

    params = dict(BASE_PARAMS)
    params.pop("acme_directory_url", None)
    obtain_acme(params)

    mock_acme.client.ClientV2.from_url.assert_called_once()
    url_arg = mock_acme.client.ClientV2.from_url.call_args[0][0]
    assert url_arg == DEFAULT_ACME_DIRECTORY


@patch("ssl_obtain_acme.ssl_secrets_client")
@patch("ssl_obtain_acme.acme")
@patch("ssl_obtain_acme.josepy")
def test_propagates_exception_on_acme_error(mock_josepy, mock_acme, mock_secrets):
    key_pem = _make_rsa_key_pem()
    mock_secrets.retrieve.return_value = {"status": "success", "secret_data": {"private_key_pem": key_pem}, "version": "v1"}

    mock_client_instance = MagicMock()
    mock_acme.client.ClientV2.from_url.return_value = MagicMock()
    mock_acme.client.ClientV2.return_value = mock_client_instance
    mock_client_instance.new_order.side_effect = Exception("ACME connection refused")

    with pytest.raises(Exception, match="ACME connection refused"):
        obtain_acme(_params())
