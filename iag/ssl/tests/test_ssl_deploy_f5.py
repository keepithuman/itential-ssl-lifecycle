import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from unittest.mock import MagicMock, patch, call
import pytest

import ssl_deploy_f5
from ssl_deploy_f5 import deploy_f5


PARAMS = {
    "f5_host": "bigip.example.com",
    "f5_user": "admin",
    "f5_pass_ref": "ssl/f5-pass",
    "cert_ref": "ssl/cert",
    "key_ref": "ssl/key",
    "cert_name": "example.com",
    "ssl_profile_name": "example-ssl-profile",
    "partition": "Common",
    "verify_ssl": False,
    "secrets_backend": "vault",
    "backend_config": {"url": "http://vault:8200", "token": "tok"},
}


def _make_secrets_side_effect():
    def _retrieve(path, backend, config):
        if path == "ssl/f5-pass":
            return {"status": "success", "secret_data": {"password": "admin123"}, "version": "v1"}
        if path == "ssl/cert":
            return {"status": "success", "secret_data": {"cert_pem": "CERT_PEM", "chain_pem": "CHAIN_PEM"}, "version": "v1"}
        if path == "ssl/key":
            return {"status": "success", "secret_data": {"private_key_pem": "PRIV_KEY_PEM"}, "version": "v1"}
    return _retrieve


@patch("ssl_deploy_f5.ssl_secrets_client")
@patch("ssl_deploy_f5.requests")
def test_successful_deploy(mock_requests, mock_secrets):
    mock_secrets.retrieve.side_effect = _make_secrets_side_effect()
    mock_requests.post.return_value = MagicMock(status_code=200)
    mock_requests.patch.return_value = MagicMock(status_code=200)

    result = deploy_f5(PARAMS)

    assert result["status"] == "success"
    assert result["deployed"] is True
    assert result["profile_updated"] is True


@patch("ssl_deploy_f5.ssl_secrets_client")
@patch("ssl_deploy_f5.requests")
def test_cert_installed_via_correct_endpoint(mock_requests, mock_secrets):
    mock_secrets.retrieve.side_effect = _make_secrets_side_effect()
    mock_requests.post.return_value = MagicMock(status_code=200)
    mock_requests.patch.return_value = MagicMock(status_code=200)

    deploy_f5(PARAMS)

    post_urls = [c[0][0] for c in mock_requests.post.call_args_list]
    cert_url = "https://bigip.example.com/mgmt/tm/sys/crypto/cert"
    assert cert_url in post_urls

    cert_call_kwargs = next(c[1] for c in mock_requests.post.call_args_list if c[0][0] == cert_url)
    assert cert_call_kwargs["json"]["from-editor"] == "CERT_PEM"


@patch("ssl_deploy_f5.ssl_secrets_client")
@patch("ssl_deploy_f5.requests")
def test_key_installed_via_correct_endpoint(mock_requests, mock_secrets):
    mock_secrets.retrieve.side_effect = _make_secrets_side_effect()
    mock_requests.post.return_value = MagicMock(status_code=200)
    mock_requests.patch.return_value = MagicMock(status_code=200)

    deploy_f5(PARAMS)

    post_urls = [c[0][0] for c in mock_requests.post.call_args_list]
    key_url = "https://bigip.example.com/mgmt/tm/sys/crypto/key"
    assert key_url in post_urls


@patch("ssl_deploy_f5.ssl_secrets_client")
@patch("ssl_deploy_f5.requests")
def test_ssl_profile_updated(mock_requests, mock_secrets):
    mock_secrets.retrieve.side_effect = _make_secrets_side_effect()
    mock_requests.post.return_value = MagicMock(status_code=200)
    mock_requests.patch.return_value = MagicMock(status_code=200)

    deploy_f5(PARAMS)

    patch_url = mock_requests.patch.call_args[0][0]
    assert "client-ssl" in patch_url
    assert "example-ssl-profile" in patch_url


@patch("ssl_deploy_f5.ssl_secrets_client")
@patch("ssl_deploy_f5.requests")
def test_correct_partition_used(mock_requests, mock_secrets):
    mock_secrets.retrieve.side_effect = _make_secrets_side_effect()
    mock_requests.post.return_value = MagicMock(status_code=200)
    mock_requests.patch.return_value = MagicMock(status_code=200)

    params = dict(PARAMS, partition="MyPartition")
    deploy_f5(params)

    post_bodies = [c[1]["json"] for c in mock_requests.post.call_args_list]
    patch_url = mock_requests.patch.call_args[0][0]
    assert all("/MyPartition/" in b["name"] for b in post_bodies)
    assert "~MyPartition~" in patch_url


@patch("ssl_deploy_f5.ssl_secrets_client")
@patch("ssl_deploy_f5.requests")
def test_f5_password_retrieved_from_secrets_backend(mock_requests, mock_secrets):
    mock_secrets.retrieve.side_effect = _make_secrets_side_effect()
    mock_requests.post.return_value = MagicMock(status_code=200)
    mock_requests.patch.return_value = MagicMock(status_code=200)

    deploy_f5(PARAMS)

    paths_called = [c[0][0] for c in mock_secrets.retrieve.call_args_list]
    assert "ssl/f5-pass" in paths_called


@patch("ssl_deploy_f5.ssl_secrets_client")
@patch("ssl_deploy_f5.requests")
def test_rest_error_returns_error_dict(mock_requests, mock_secrets):
    mock_secrets.retrieve.side_effect = _make_secrets_side_effect()
    mock_requests.post.side_effect = Exception("Connection timed out")

    result = deploy_f5(PARAMS)

    assert result["status"] == "error"
    assert result["deployed"] is False


@patch("ssl_deploy_f5.ssl_secrets_client")
@patch("ssl_deploy_f5.requests")
def test_default_partition_is_common(mock_requests, mock_secrets):
    mock_secrets.retrieve.side_effect = _make_secrets_side_effect()
    mock_requests.post.return_value = MagicMock(status_code=200)
    mock_requests.patch.return_value = MagicMock(status_code=200)

    params = {k: v for k, v in PARAMS.items() if k != "partition"}
    deploy_f5(params)

    post_urls = [c[0][0] for c in mock_requests.post.call_args_list]
    patch_url = mock_requests.patch.call_args[0][0]
    assert any("~Common~" in u or "/Common/" in u for u in post_urls + [patch_url])


@patch("ssl_deploy_f5.ssl_secrets_client")
@patch("ssl_deploy_f5.requests")
def test_verify_ssl_false_passed_to_requests(mock_requests, mock_secrets):
    mock_secrets.retrieve.side_effect = _make_secrets_side_effect()
    mock_requests.post.return_value = MagicMock(status_code=200)
    mock_requests.patch.return_value = MagicMock(status_code=200)

    deploy_f5(PARAMS)

    for c in mock_requests.post.call_args_list:
        assert c[1].get("verify") is False
    patch_kwargs = mock_requests.patch.call_args[1]
    assert patch_kwargs.get("verify") is False
