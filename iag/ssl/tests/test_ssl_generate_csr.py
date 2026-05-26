import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
from unittest.mock import patch, MagicMock
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from ssl_generate_csr import generate_csr


BASE_PARAMS = {
    "domain": "example.com",
    "sans": [],
    "secrets_backend": "vault",
    "backend_config": {"url": "http://vault:8200", "token": "test-token"},
    "secret_path_prefix": "ssl/keys",
}


def _params(**overrides):
    p = dict(BASE_PARAMS)
    p.update(overrides)
    return p


@patch("ssl_generate_csr.ssl_secrets_client")
def test_rsa2048_key_generated(mock_client):
    mock_client.store.return_value = {"status": "success", "version": "v1"}
    result = generate_csr(_params(key_type="rsa2048"))
    assert result["csr_pem"].startswith("-----BEGIN CERTIFICATE REQUEST-----")
    assert "example.com" in result["key_ref"]
    mock_client.store.assert_called_once()


@patch("ssl_generate_csr.ssl_secrets_client")
def test_ecdsa_p256_key_generated(mock_client):
    mock_client.store.return_value = {"status": "success", "version": "v1"}
    result = generate_csr(_params(key_type="ecdsa_p256"))
    assert result["csr_pem"].startswith("-----BEGIN CERTIFICATE REQUEST-----")
    assert result["status"] == "success"


@patch("ssl_generate_csr.ssl_secrets_client")
def test_sans_included_in_csr(mock_client):
    mock_client.store.return_value = {"status": "success", "version": "v1"}
    result = generate_csr(_params(sans=["api.example.com", "www.example.com"]))
    csr = x509.load_pem_x509_csr(result["csr_pem"].encode())
    san_ext = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    dns_names = san_ext.value.get_values_for_type(x509.DNSName)
    assert "api.example.com" in dns_names
    assert "www.example.com" in dns_names


@patch("ssl_generate_csr.ssl_secrets_client")
def test_domain_auto_added_to_sans(mock_client):
    mock_client.store.return_value = {"status": "success", "version": "v1"}
    result = generate_csr(_params(domain="example.com", sans=[]))
    csr = x509.load_pem_x509_csr(result["csr_pem"].encode())
    san_ext = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    dns_names = san_ext.value.get_values_for_type(x509.DNSName)
    assert "example.com" in dns_names


@patch("ssl_generate_csr.ssl_secrets_client")
def test_invalid_key_type_raises(mock_client):
    with pytest.raises(ValueError):
        generate_csr(_params(key_type="dh2048"))


@patch("ssl_generate_csr.ssl_secrets_client")
def test_secret_path_construction(mock_client):
    mock_client.store.return_value = {"status": "success", "version": "v1"}
    generate_csr(_params(secret_path_prefix="ssl/keys", domain="example.com"))
    call_args = mock_client.store.call_args
    assert call_args[0][0] == "ssl/keys/example.com/private_key"


@patch("ssl_generate_csr.ssl_secrets_client")
def test_store_failure_propagates(mock_client):
    mock_client.store.side_effect = Exception("Vault error")
    with pytest.raises(Exception, match="Vault error"):
        generate_csr(_params())
