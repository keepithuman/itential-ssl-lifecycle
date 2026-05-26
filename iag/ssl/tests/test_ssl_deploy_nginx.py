import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from unittest.mock import MagicMock, patch, call
import pytest

import ssl_deploy_nginx
from ssl_deploy_nginx import deploy_nginx


PARAMS = {
    "host": "192.168.1.10",
    "port": 22,
    "ssh_user": "root",
    "ssh_key_ref": "ssl/ssh-key",
    "cert_ref": "ssl/cert",
    "key_ref": "ssl/key",
    "cert_path": "/etc/ssl/certs/example.com.crt",
    "key_path": "/etc/ssl/private/example.com.key",
    "chain_path": "/etc/ssl/certs/example.com-chain.crt",
    "nginx_reload_cmd": "systemctl reload nginx",
    "secrets_backend": "vault",
    "backend_config": {"url": "http://vault:8200", "token": "tok"},
}


def _make_secrets_side_effect():
    def _retrieve(path, backend, config):
        if path == "ssl/ssh-key":
            return {"status": "success", "secret_data": {"ssh_key_pem": "SSH_KEY_PEM"}, "version": "v1"}
        if path == "ssl/cert":
            return {"status": "success", "secret_data": {"cert_pem": "CERT_PEM", "chain_pem": "CHAIN_PEM"}, "version": "v1"}
        if path == "ssl/key":
            return {"status": "success", "secret_data": {"private_key_pem": "PRIV_KEY_PEM"}, "version": "v1"}
    return _retrieve


def _build_sftp_mock():
    sftp = MagicMock()
    file_handle = MagicMock()
    sftp.open.return_value = file_handle
    return sftp, file_handle


def _build_channel_mock(exit_code=0):
    channel = MagicMock()
    channel.recv_exit_status.return_value = exit_code
    stdout = MagicMock()
    stdout.channel = channel
    return stdout


@patch("ssl_deploy_nginx.ssl_secrets_client")
@patch("ssl_deploy_nginx.paramiko")
def test_successful_deploy(mock_paramiko, mock_secrets):
    mock_secrets.retrieve.side_effect = _make_secrets_side_effect()
    sftp, _ = _build_sftp_mock()
    client = MagicMock()
    client.open_sftp.return_value = sftp
    stdout = _build_channel_mock(0)
    client.exec_command.return_value = (MagicMock(), stdout, MagicMock())
    mock_paramiko.SSHClient.return_value = client
    mock_paramiko.RSAKey.return_value = MagicMock()

    result = deploy_nginx(PARAMS)

    assert result["status"] == "success"
    assert result["deployed"] is True


@patch("ssl_deploy_nginx.ssl_secrets_client")
@patch("ssl_deploy_nginx.paramiko")
def test_files_written_to_correct_paths(mock_paramiko, mock_secrets):
    mock_secrets.retrieve.side_effect = _make_secrets_side_effect()
    sftp, file_handle = _build_sftp_mock()
    client = MagicMock()
    client.open_sftp.return_value = sftp
    stdout = _build_channel_mock(0)
    client.exec_command.return_value = (MagicMock(), stdout, MagicMock())
    mock_paramiko.SSHClient.return_value = client
    mock_paramiko.RSAKey.return_value = MagicMock()

    deploy_nginx(PARAMS)

    open_calls = [c[0][0] for c in sftp.open.call_args_list]
    assert PARAMS["cert_path"] in open_calls
    assert PARAMS["key_path"] in open_calls
    assert PARAMS["chain_path"] in open_calls


@patch("ssl_deploy_nginx.ssl_secrets_client")
@patch("ssl_deploy_nginx.paramiko")
def test_key_file_permissions_set_to_0o600(mock_paramiko, mock_secrets):
    mock_secrets.retrieve.side_effect = _make_secrets_side_effect()
    sftp, _ = _build_sftp_mock()
    client = MagicMock()
    client.open_sftp.return_value = sftp
    stdout = _build_channel_mock(0)
    client.exec_command.return_value = (MagicMock(), stdout, MagicMock())
    mock_paramiko.SSHClient.return_value = client
    mock_paramiko.RSAKey.return_value = MagicMock()

    deploy_nginx(PARAMS)

    sftp.chmod.assert_called_once_with(PARAMS["key_path"], 0o600)


@patch("ssl_deploy_nginx.ssl_secrets_client")
@patch("ssl_deploy_nginx.paramiko")
def test_reload_command_executed(mock_paramiko, mock_secrets):
    mock_secrets.retrieve.side_effect = _make_secrets_side_effect()
    sftp, _ = _build_sftp_mock()
    client = MagicMock()
    client.open_sftp.return_value = sftp
    stdout = _build_channel_mock(0)
    client.exec_command.return_value = (MagicMock(), stdout, MagicMock())
    mock_paramiko.SSHClient.return_value = client
    mock_paramiko.RSAKey.return_value = MagicMock()

    deploy_nginx(PARAMS)

    client.exec_command.assert_called_once_with("systemctl reload nginx")


@patch("ssl_deploy_nginx.ssl_secrets_client")
@patch("ssl_deploy_nginx.paramiko")
def test_custom_reload_command(mock_paramiko, mock_secrets):
    mock_secrets.retrieve.side_effect = _make_secrets_side_effect()
    sftp, _ = _build_sftp_mock()
    client = MagicMock()
    client.open_sftp.return_value = sftp
    stdout = _build_channel_mock(0)
    client.exec_command.return_value = (MagicMock(), stdout, MagicMock())
    mock_paramiko.SSHClient.return_value = client
    mock_paramiko.RSAKey.return_value = MagicMock()

    params = dict(PARAMS, nginx_reload_cmd="service nginx reload")
    deploy_nginx(params)

    client.exec_command.assert_called_once_with("service nginx reload")


@patch("ssl_deploy_nginx.ssl_secrets_client")
@patch("ssl_deploy_nginx.paramiko")
def test_ssh_connection_failure_returns_error(mock_paramiko, mock_secrets):
    mock_secrets.retrieve.side_effect = _make_secrets_side_effect()
    client = MagicMock()
    client.connect.side_effect = Exception("Connection refused")
    mock_paramiko.SSHClient.return_value = client
    mock_paramiko.RSAKey.return_value = MagicMock()

    result = deploy_nginx(PARAMS)

    assert result["status"] == "error"
    assert result["deployed"] is False
    assert "Connection refused" in result["error"]


@patch("ssl_deploy_nginx.ssl_secrets_client")
@patch("ssl_deploy_nginx.paramiko")
def test_ssh_key_retrieved_from_secrets_backend(mock_paramiko, mock_secrets):
    mock_secrets.retrieve.side_effect = _make_secrets_side_effect()
    sftp, _ = _build_sftp_mock()
    client = MagicMock()
    client.open_sftp.return_value = sftp
    stdout = _build_channel_mock(0)
    client.exec_command.return_value = (MagicMock(), stdout, MagicMock())
    mock_paramiko.SSHClient.return_value = client
    mock_paramiko.RSAKey.return_value = MagicMock()

    deploy_nginx(PARAMS)

    paths_called = [c[0][0] for c in mock_secrets.retrieve.call_args_list]
    assert "ssl/ssh-key" in paths_called


@patch("ssl_deploy_nginx.ssl_secrets_client")
@patch("ssl_deploy_nginx.paramiko")
def test_default_port_is_22(mock_paramiko, mock_secrets):
    mock_secrets.retrieve.side_effect = _make_secrets_side_effect()
    sftp, _ = _build_sftp_mock()
    client = MagicMock()
    client.open_sftp.return_value = sftp
    stdout = _build_channel_mock(0)
    client.exec_command.return_value = (MagicMock(), stdout, MagicMock())
    mock_paramiko.SSHClient.return_value = client
    mock_paramiko.RSAKey.return_value = MagicMock()

    params = {k: v for k, v in PARAMS.items() if k != "port"}
    deploy_nginx(params)

    args, kwargs = client.connect.call_args
    assert args[1] == 22 or kwargs.get("port") == 22
