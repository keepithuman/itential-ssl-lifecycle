import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import datetime
import pytest
from unittest.mock import patch, MagicMock, call

from ssl_expiry_sweep import expiry_sweep


BACKEND_PARAMS = {
    "secrets_backend": "vault",
    "backend_config": {"url": "http://vault:8200", "token": "test-token"},
    "cert_index_path": "ssl/index",
    "alert_thresholds": [30, 14, 7, 1],
}


def _make_cert_entry(domain, cert_ref=None, endpoints=None):
    cert_ref = cert_ref or f"ssl/certs/{domain}/cert"
    return {"domain": domain, "cert_ref": cert_ref, "key_ref": f"ssl/certs/{domain}/key", "endpoints": endpoints or []}


def _make_index(certs):
    return {"status": "success", "secret_data": {"certs": certs}, "version": 1}


def _make_cert_data(expires_at_iso):
    return {"status": "success", "secret_data": {"cert_pem": "---CERT---", "expires_at": expires_at_iso}, "version": 1}


def _iso_from_now(days):
    dt = datetime.datetime(2025, 5, 26, 12, 0, 0, tzinfo=datetime.timezone.utc) + datetime.timedelta(days=days)
    return dt.isoformat()


FIXED_NOW = datetime.datetime(2025, 5, 26, 12, 0, 0, tzinfo=datetime.timezone.utc)


@patch("ssl_expiry_sweep.datetime")
@patch("ssl_expiry_sweep.ssl_secrets_client")
def test_cert_within_30_day_threshold_returned(mock_client, mock_dt):
    mock_dt.datetime.now.return_value = FIXED_NOW
    mock_dt.datetime.fromisoformat = datetime.datetime.fromisoformat
    mock_dt.timezone.utc = datetime.timezone.utc
    mock_dt.timedelta = datetime.timedelta

    expires_iso = _iso_from_now(25)
    mock_client.retrieve.side_effect = [
        _make_index([_make_cert_entry("example.com")]),
        _make_cert_data(expires_iso),
    ]

    result = expiry_sweep(BACKEND_PARAMS)

    assert result["status"] == "success"
    assert len(result["expiring_certs"]) == 1
    assert result["expiring_certs"][0]["threshold_breached"] == 30
    assert result["expiring_certs"][0]["needs_renewal"] is True


@patch("ssl_expiry_sweep.datetime")
@patch("ssl_expiry_sweep.ssl_secrets_client")
def test_cert_within_7_day_threshold(mock_client, mock_dt):
    mock_dt.datetime.now.return_value = FIXED_NOW
    mock_dt.datetime.fromisoformat = datetime.datetime.fromisoformat
    mock_dt.timezone.utc = datetime.timezone.utc
    mock_dt.timedelta = datetime.timedelta

    expires_iso = _iso_from_now(5)
    mock_client.retrieve.side_effect = [
        _make_index([_make_cert_entry("example.com")]),
        _make_cert_data(expires_iso),
    ]

    result = expiry_sweep(BACKEND_PARAMS)

    assert result["expiring_certs"][0]["threshold_breached"] == 7


@patch("ssl_expiry_sweep.datetime")
@patch("ssl_expiry_sweep.ssl_secrets_client")
def test_cert_not_expiring_not_returned(mock_client, mock_dt):
    mock_dt.datetime.now.return_value = FIXED_NOW
    mock_dt.datetime.fromisoformat = datetime.datetime.fromisoformat
    mock_dt.timezone.utc = datetime.timezone.utc
    mock_dt.timedelta = datetime.timedelta

    expires_iso = _iso_from_now(60)
    mock_client.retrieve.side_effect = [
        _make_index([_make_cert_entry("example.com")]),
        _make_cert_data(expires_iso),
    ]

    result = expiry_sweep(BACKEND_PARAMS)

    assert result["expiring_certs"] == []


@patch("ssl_expiry_sweep.datetime")
@patch("ssl_expiry_sweep.ssl_secrets_client")
def test_multiple_certs_only_expiring_returned(mock_client, mock_dt):
    mock_dt.datetime.now.return_value = FIXED_NOW
    mock_dt.datetime.fromisoformat = datetime.datetime.fromisoformat
    mock_dt.timezone.utc = datetime.timezone.utc
    mock_dt.timedelta = datetime.timedelta

    certs = [
        _make_cert_entry("a.example.com"),
        _make_cert_entry("b.example.com"),
        _make_cert_entry("c.example.com"),
    ]
    mock_client.retrieve.side_effect = [
        _make_index(certs),
        _make_cert_data(_iso_from_now(5)),
        _make_cert_data(_iso_from_now(60)),
        _make_cert_data(_iso_from_now(12)),
    ]

    result = expiry_sweep(BACKEND_PARAMS)

    assert len(result["expiring_certs"]) == 2
    domains = {c["domain"] for c in result["expiring_certs"]}
    assert "a.example.com" in domains
    assert "c.example.com" in domains


@patch("ssl_expiry_sweep.datetime")
@patch("ssl_expiry_sweep.ssl_secrets_client")
def test_days_remaining_calculated_correctly(mock_client, mock_dt):
    mock_dt.datetime.now.return_value = FIXED_NOW
    mock_dt.datetime.fromisoformat = datetime.datetime.fromisoformat
    mock_dt.timezone.utc = datetime.timezone.utc
    mock_dt.timedelta = datetime.timedelta

    expires_iso = _iso_from_now(14)
    mock_client.retrieve.side_effect = [
        _make_index([_make_cert_entry("example.com")]),
        _make_cert_data(expires_iso),
    ]

    result = expiry_sweep(BACKEND_PARAMS)

    assert result["expiring_certs"][0]["days_remaining"] == 14
    assert result["expiring_certs"][0]["threshold_breached"] == 14


@patch("ssl_expiry_sweep.datetime")
@patch("ssl_expiry_sweep.ssl_secrets_client")
def test_total_checked_reflects_all_certs(mock_client, mock_dt):
    mock_dt.datetime.now.return_value = FIXED_NOW
    mock_dt.datetime.fromisoformat = datetime.datetime.fromisoformat
    mock_dt.timezone.utc = datetime.timezone.utc
    mock_dt.timedelta = datetime.timedelta

    certs = [
        _make_cert_entry("a.example.com"),
        _make_cert_entry("b.example.com"),
        _make_cert_entry("c.example.com"),
    ]
    mock_client.retrieve.side_effect = [
        _make_index(certs),
        _make_cert_data(_iso_from_now(5)),
        _make_cert_data(_iso_from_now(60)),
        _make_cert_data(_iso_from_now(12)),
    ]

    result = expiry_sweep(BACKEND_PARAMS)

    assert result["total_checked"] == 3
    assert len(result["expiring_certs"]) == 2


@patch("ssl_expiry_sweep.datetime")
@patch("ssl_expiry_sweep.ssl_secrets_client")
def test_retrieve_called_for_each_cert(mock_client, mock_dt):
    mock_dt.datetime.now.return_value = FIXED_NOW
    mock_dt.datetime.fromisoformat = datetime.datetime.fromisoformat
    mock_dt.timezone.utc = datetime.timezone.utc
    mock_dt.timedelta = datetime.timedelta

    certs = [
        _make_cert_entry("a.example.com"),
        _make_cert_entry("b.example.com"),
        _make_cert_entry("c.example.com"),
    ]
    mock_client.retrieve.side_effect = [
        _make_index(certs),
        _make_cert_data(_iso_from_now(5)),
        _make_cert_data(_iso_from_now(60)),
        _make_cert_data(_iso_from_now(12)),
    ]

    expiry_sweep(BACKEND_PARAMS)

    assert mock_client.retrieve.call_count == 4


@patch("ssl_expiry_sweep.datetime")
@patch("ssl_expiry_sweep.ssl_secrets_client")
def test_empty_index_returns_empty_expiring_certs(mock_client, mock_dt):
    mock_dt.datetime.now.return_value = FIXED_NOW
    mock_dt.datetime.fromisoformat = datetime.datetime.fromisoformat
    mock_dt.timezone.utc = datetime.timezone.utc
    mock_dt.timedelta = datetime.timedelta

    mock_client.retrieve.return_value = _make_index([])

    result = expiry_sweep(BACKEND_PARAMS)

    assert result["status"] == "success"
    assert result["expiring_certs"] == []
    assert result["total_checked"] == 0


@patch("ssl_expiry_sweep.ssl_secrets_client")
def test_secrets_client_error_returns_error_dict(mock_client):
    mock_client.retrieve.side_effect = Exception("Connection refused")

    result = expiry_sweep(BACKEND_PARAMS)

    assert result["status"] == "error"
    assert "Connection refused" in result["error"]
    assert result["expiring_certs"] == []
