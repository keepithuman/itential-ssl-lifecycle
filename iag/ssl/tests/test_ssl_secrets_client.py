import sys
import os
import json
import pytest
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import ssl_secrets_client


def _mock_hvac():
    mock_hvac = MagicMock()
    mock_client = MagicMock()
    mock_hvac.Client.return_value = mock_client
    return mock_hvac, mock_client


def _mock_requests():
    return MagicMock()


class TestVaultStore:
    def test_store_calls_create_or_update_and_returns_version(self, vault_backend_config):
        mock_hvac, mock_client = _mock_hvac()
        mock_client.secrets.kv.v2.create_or_update_secret.return_value = {"data": {"version": 5}}

        with patch.dict("sys.modules", {"hvac": mock_hvac}):
            result = ssl_secrets_client.store("certs/test", {"cert": "pem"}, "vault", vault_backend_config)

        mock_client.secrets.kv.v2.create_or_update_secret.assert_called_once_with(
            path="certs/test", secret={"cert": "pem"}, mount_point="secret"
        )
        assert result == {"status": "success", "version": 5}


class TestVaultRetrieve:
    def test_retrieve_returns_secret_data_and_version(self, vault_backend_config):
        mock_hvac, mock_client = _mock_hvac()
        mock_client.secrets.kv.v2.read_secret_version.return_value = {
            "data": {"data": {"cert": "pem"}, "metadata": {"version": 3}}
        }

        with patch.dict("sys.modules", {"hvac": mock_hvac}):
            result = ssl_secrets_client.retrieve("certs/test", "vault", vault_backend_config)

        assert result["status"] == "success"
        assert result["secret_data"] == {"cert": "pem"}
        assert result["version"] == 3

    def test_retrieve_passes_version_kwarg(self, vault_backend_config):
        mock_hvac, mock_client = _mock_hvac()
        mock_client.secrets.kv.v2.read_secret_version.return_value = {
            "data": {"data": {"cert": "pem"}, "metadata": {"version": 2}}
        }

        with patch.dict("sys.modules", {"hvac": mock_hvac}):
            ssl_secrets_client.retrieve("certs/test", "vault", vault_backend_config, version=2)

        call_kwargs = mock_client.secrets.kv.v2.read_secret_version.call_args
        assert call_kwargs[1].get("version") == 2 or call_kwargs.kwargs.get("version") == 2


class TestVaultRollback:
    def test_rollback_success_returns_previous_version(self, vault_backend_config):
        mock_hvac, mock_client = _mock_hvac()
        mock_client.secrets.kv.v2.read_secret_metadata.return_value = {"data": {"current_version": 3}}
        mock_client.secrets.kv.v2.read_secret_version.return_value = {
            "data": {"data": {"cert": "old-pem"}, "metadata": {"version": 2}}
        }

        with patch.dict("sys.modules", {"hvac": mock_hvac}):
            result = ssl_secrets_client.rollback("certs/test", "vault", vault_backend_config)

        assert result["status"] == "success"
        assert result["version"] == 2

    def test_rollback_raises_when_current_version_is_1(self, vault_backend_config):
        mock_hvac, mock_client = _mock_hvac()
        mock_client.secrets.kv.v2.read_secret_metadata.return_value = {"data": {"current_version": 1}}

        with patch.dict("sys.modules", {"hvac": mock_hvac}):
            with pytest.raises(ValueError):
                ssl_secrets_client.rollback("certs/test", "vault", vault_backend_config)


class TestAWSStore:
    def test_store_new_secret_calls_create_when_not_found(self, aws_backend_config):
        mock_boto3 = MagicMock()
        mock_client = MagicMock()
        mock_boto3.client.return_value = mock_client

        class FakeClientError(Exception):
            def __init__(self, response, operation_name):
                self.response = response

        mock_botocore_exc = MagicMock()
        mock_botocore_exc.ClientError = FakeClientError
        error_response = {"Error": {"Code": "ResourceNotFoundException", "Message": "not found"}}
        mock_client.put_secret_value.side_effect = FakeClientError(error_response, "PutSecretValue")
        mock_client.create_secret.return_value = {"VersionId": "v1"}

        with patch.dict("sys.modules", {"boto3": mock_boto3, "botocore": MagicMock(),
                                        "botocore.exceptions": mock_botocore_exc}):
            result = ssl_secrets_client.store("certs/test", {"cert": "pem"}, "aws", aws_backend_config)

        mock_client.create_secret.assert_called_once()
        assert result == {"status": "success", "version": "v1"}

    def test_store_existing_secret_does_not_call_create(self, aws_backend_config):
        mock_boto3 = MagicMock()
        mock_client = MagicMock()
        mock_boto3.client.return_value = mock_client
        mock_client.put_secret_value.return_value = {"VersionId": "v2"}

        with patch.dict("sys.modules", {"boto3": mock_boto3, "botocore": MagicMock(),
                                        "botocore.exceptions": MagicMock()}):
            result = ssl_secrets_client.store("certs/test", {"cert": "pem"}, "aws", aws_backend_config)

        mock_client.create_secret.assert_not_called()
        assert result == {"status": "success", "version": "v2"}


class TestAWSRetrieve:
    def test_retrieve_parses_secret_string_as_json(self, aws_backend_config):
        mock_boto3 = MagicMock()
        mock_client = MagicMock()
        mock_boto3.client.return_value = mock_client
        mock_client.get_secret_value.return_value = {
            "SecretString": json.dumps({"cert": "pem", "key": "private"}),
            "VersionId": "abc123",
        }

        with patch.dict("sys.modules", {"boto3": mock_boto3}):
            result = ssl_secrets_client.retrieve("certs/test", "aws", aws_backend_config)

        assert result["status"] == "success"
        assert result["secret_data"] == {"cert": "pem", "key": "private"}
        assert result["version"] == "abc123"


class TestAWSRollback:
    def test_rollback_calls_get_secret_with_awsprevious_stage(self, aws_backend_config):
        mock_boto3 = MagicMock()
        mock_client = MagicMock()
        mock_boto3.client.return_value = mock_client
        mock_client.get_secret_value.return_value = {
            "SecretString": json.dumps({"cert": "old-pem"}),
            "VersionId": "prev-version",
        }

        with patch.dict("sys.modules", {"boto3": mock_boto3}):
            result = ssl_secrets_client.rollback("certs/test", "aws", aws_backend_config)

        mock_client.get_secret_value.assert_called_once_with(
            SecretId="certs/test", VersionStage="AWSPREVIOUS"
        )
        assert result["status"] == "success"


class TestCyberArkStore:
    def test_store_posts_to_correct_url_with_headers(self, cyberark_backend_config):
        mock_requests = _mock_requests()
        mock_resp = MagicMock()
        mock_resp.json.return_value = {"id": "acct-001"}
        mock_requests.post.return_value = mock_resp

        with patch.dict("sys.modules", {"requests": mock_requests}):
            result = ssl_secrets_client.store(
                "certs/test", {"cert": "pem"}, "cyberark", cyberark_backend_config
            )

        call_args = mock_requests.post.call_args
        assert call_args[0][0] == "https://cyberark.example.com/PasswordVault/API/Accounts"
        assert "Authorization" in call_args[1]["headers"]
        assert result["status"] == "success"
        assert result["version"] == "acct-001"


class TestCyberArkRetrieve:
    def test_retrieve_returns_secret_data_with_content_value(self, cyberark_backend_config):
        mock_requests = _mock_requests()
        mock_resp = MagicMock()
        mock_resp.json.return_value = {"Content": "pem-data", "Version": "42"}
        mock_requests.get.return_value = mock_resp

        with patch.dict("sys.modules", {"requests": mock_requests}):
            result = ssl_secrets_client.retrieve("certs/test", "cyberark", cyberark_backend_config)

        assert result["status"] == "success"
        assert result["secret_data"] == {"value": "pem-data"}


class TestUnknownBackend:
    def test_store_raises_value_error_for_unknown_backend(self):
        with pytest.raises(ValueError):
            ssl_secrets_client.store("certs/test", {}, "unknown", {})

    def test_retrieve_raises_value_error_for_unknown_backend(self):
        with pytest.raises(ValueError):
            ssl_secrets_client.retrieve("certs/test", "unknown", {})

    def test_rollback_raises_value_error_for_unknown_backend(self):
        with pytest.raises(ValueError):
            ssl_secrets_client.rollback("certs/test", "unknown", {})


class TestMainRouting:
    @patch.object(ssl_secrets_client, "store")
    def test_main_routes_store_action(self, mock_store):
        mock_store.return_value = {"status": "success", "version": 1}
        params = {
            "action": "store",
            "secret_path": "certs/test",
            "secret_data": {"cert": "pem"},
            "secrets_backend": "vault",
            "backend_config": {"url": "http://vault:8200", "token": "tok"},
        }

        result = ssl_secrets_client.main(params)

        mock_store.assert_called_once_with(
            "certs/test", {"cert": "pem"}, "vault", {"url": "http://vault:8200", "token": "tok"}
        )
        assert result["status"] == "success"

    def test_main_raises_for_unknown_action(self):
        with pytest.raises(ValueError):
            ssl_secrets_client.main({"action": "unknown"})
