import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
from unittest.mock import MagicMock, patch

from ssl_rollback import rollback_endpoint


NGINX_PARAMS = {
    "endpoint_type": "nginx",
    "endpoint_config": {
        "host": "web01.example.com",
        "ssh_user": "deploy",
        "ssh_key_ref": "ssl/keys/deploy-key",
        "cert_path": "/etc/ssl/certs/api.crt",
        "key_path": "/etc/ssl/private/api.key",
        "chain_path": "/etc/ssl/certs/api-chain.crt",
    },
    "cert_path_prefix": "ssl/certs",
    "domain": "api.example.com",
    "secrets_backend": "vault",
    "backend_config": {"url": "http://vault:8200", "token": "test-token"},
}

F5_PARAMS = {
    "endpoint_type": "f5",
    "endpoint_config": {
        "f5_host": "bigip.example.com",
        "f5_user": "admin",
        "f5_pass_ref": "ssl/keys/f5-admin",
        "cert_name": "api.example.com",
        "ssl_profile_name": "api-ssl-profile",
    },
    "cert_path_prefix": "ssl/certs",
    "domain": "api.example.com",
    "secrets_backend": "vault",
    "backend_config": {"url": "http://vault:8200", "token": "test-token"},
}

PREV_CERT_DATA = {"cert_pem": "-----BEGIN CERTIFICATE-----\nOLD\n-----END CERTIFICATE-----", "chain_pem": "CHAIN"}
PREV_KEY_DATA = {"private_key_pem": "-----BEGIN RSA PRIVATE KEY-----\nOLD\n-----END RSA PRIVATE KEY-----"}


def _make_mocks():
    mock_client = MagicMock()
    mock_nginx = MagicMock()
    mock_f5 = MagicMock()
    return mock_client, mock_nginx, mock_f5


def _inject(mock_client, mock_nginx, mock_f5):
    sys.modules["ssl_secrets_client"] = mock_client
    sys.modules["ssl_deploy_nginx"] = mock_nginx
    sys.modules["ssl_deploy_f5"] = mock_f5


def _cleanup():
    for mod in ("ssl_secrets_client", "ssl_deploy_nginx", "ssl_deploy_f5"):
        sys.modules.pop(mod, None)


def _default_rollback_side_effect(version="v0"):
    return [
        {"status": "success", "secret_data": PREV_CERT_DATA, "version": version},
        {"status": "success", "secret_data": PREV_KEY_DATA, "version": version},
    ]


def test_nginx_rollback_success():
    mock_client, mock_nginx, mock_f5 = _make_mocks()
    mock_client.rollback.side_effect = _default_rollback_side_effect()
    mock_client.store.return_value = {"status": "success"}
    mock_nginx.deploy_nginx.return_value = {"status": "success", "deployed": True}
    _inject(mock_client, mock_nginx, mock_f5)
    try:
        result = rollback_endpoint(NGINX_PARAMS)
        assert result["status"] == "success"
        assert result["rolled_back"] is True
        mock_nginx.deploy_nginx.assert_called_once()
        mock_f5.deploy_f5.assert_not_called()
    finally:
        _cleanup()


def test_f5_rollback_success():
    mock_client, mock_nginx, mock_f5 = _make_mocks()
    mock_client.rollback.side_effect = _default_rollback_side_effect()
    mock_client.store.return_value = {"status": "success"}
    mock_f5.deploy_f5.return_value = {"status": "success", "deployed": True}
    _inject(mock_client, mock_nginx, mock_f5)
    try:
        result = rollback_endpoint(F5_PARAMS)
        assert result["status"] == "success"
        assert result["rolled_back"] is True
        mock_f5.deploy_f5.assert_called_once()
        mock_nginx.deploy_nginx.assert_not_called()
    finally:
        _cleanup()


def test_previous_cert_restored_before_deploy():
    mock_client, mock_nginx, mock_f5 = _make_mocks()
    mock_client.rollback.side_effect = _default_rollback_side_effect()
    mock_client.store.return_value = {"status": "success"}
    mock_nginx.deploy_nginx.return_value = {"status": "success", "deployed": True}
    _inject(mock_client, mock_nginx, mock_f5)
    try:
        rollback_endpoint(NGINX_PARAMS)
        cert_ref = "ssl/certs/api.example.com/cert"
        store_calls = mock_client.store.call_args_list
        cert_store = next(c for c in store_calls if c[0][0] == cert_ref)
        assert cert_store[0][1] == PREV_CERT_DATA
    finally:
        _cleanup()


def test_previous_key_restored_before_deploy():
    mock_client, mock_nginx, mock_f5 = _make_mocks()
    mock_client.rollback.side_effect = _default_rollback_side_effect()
    mock_client.store.return_value = {"status": "success"}
    mock_nginx.deploy_nginx.return_value = {"status": "success", "deployed": True}
    _inject(mock_client, mock_nginx, mock_f5)
    try:
        rollback_endpoint(NGINX_PARAMS)
        key_ref = "ssl/certs/api.example.com/key"
        store_calls = mock_client.store.call_args_list
        key_store = next(c for c in store_calls if c[0][0] == key_ref)
        assert key_store[0][1] == PREV_KEY_DATA
    finally:
        _cleanup()


def test_deploy_called_with_correct_refs():
    mock_client, mock_nginx, mock_f5 = _make_mocks()
    mock_client.rollback.side_effect = _default_rollback_side_effect()
    mock_client.store.return_value = {"status": "success"}
    mock_nginx.deploy_nginx.return_value = {"status": "success", "deployed": True}
    _inject(mock_client, mock_nginx, mock_f5)
    try:
        rollback_endpoint(NGINX_PARAMS)
        deploy_params = mock_nginx.deploy_nginx.call_args[0][0]
        assert deploy_params["cert_ref"] == "ssl/certs/api.example.com/cert"
        assert deploy_params["key_ref"] == "ssl/certs/api.example.com/key"
    finally:
        _cleanup()


def test_rollback_failure_returns_error_dict():
    mock_client, mock_nginx, mock_f5 = _make_mocks()
    mock_client.rollback.side_effect = Exception("Vault connection failed")
    _inject(mock_client, mock_nginx, mock_f5)
    try:
        result = rollback_endpoint(NGINX_PARAMS)
        assert result["status"] == "error"
        assert result["rolled_back"] is False
        assert "Vault connection failed" in result["error"]
    finally:
        _cleanup()


def test_unknown_endpoint_type_returns_error():
    mock_client, mock_nginx, mock_f5 = _make_mocks()
    mock_client.rollback.side_effect = _default_rollback_side_effect()
    mock_client.store.return_value = {"status": "success"}
    _inject(mock_client, mock_nginx, mock_f5)
    try:
        params = {**NGINX_PARAMS, "endpoint_type": "haproxy"}
        result = rollback_endpoint(params)
        assert result["status"] == "error"
        assert result["rolled_back"] is False
        assert "haproxy" in result["error"]
    finally:
        _cleanup()


def test_version_restored_in_return_value():
    mock_client, mock_nginx, mock_f5 = _make_mocks()
    mock_client.rollback.side_effect = _default_rollback_side_effect(version="v2")
    mock_client.store.return_value = {"status": "success"}
    mock_nginx.deploy_nginx.return_value = {"status": "success", "deployed": True}
    _inject(mock_client, mock_nginx, mock_f5)
    try:
        result = rollback_endpoint(NGINX_PARAMS)
        assert result["version_restored"] == "v2"
    finally:
        _cleanup()
