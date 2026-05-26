import pytest
import json


@pytest.fixture
def vault_backend_config():
    return {"url": "http://vault:8200", "token": "test-token", "mount": "secret"}


@pytest.fixture
def cyberark_backend_config():
    return {
        "url": "https://cyberark.example.com",
        "ccp_url": "https://cyberark-ccp.example.com",
        "token": "test-token",
        "app_id": "SSL_App",
        "safe": "SSL_Certs",
    }


@pytest.fixture
def aws_backend_config():
    return {
        "region": "us-east-1",
        "access_key_id": "AKIATEST",
        "secret_access_key": "testsecret",
    }


@pytest.fixture
def sample_cert_data():
    return {
        "cert_pem": "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----",
        "chain_pem": "-----BEGIN CERTIFICATE-----\nCHAIN\n-----END CERTIFICATE-----",
        "expires_at": "2027-05-26T00:00:00Z",
    }
