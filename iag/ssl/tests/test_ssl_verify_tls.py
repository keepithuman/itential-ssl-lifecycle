import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from datetime import datetime, timezone, timedelta
from unittest.mock import MagicMock, patch
import pytest

import ssl_verify_tls
from ssl_verify_tls import verify_tls


def _make_cert_mock(cn, sans, expiry_dt):
    cert = MagicMock()

    cn_attr = MagicMock()
    cn_attr.value = cn
    cert.subject.get_attributes_for_oid.return_value = [cn_attr]

    san_ext = MagicMock()
    san_ext.value.get_values_for_type.return_value = sans
    cert.extensions.get_extension_for_class.return_value = san_ext

    cert.not_valid_after_utc = expiry_dt
    return cert


BASE_EXPIRY = datetime(2027, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
BASE_PARAMS = {
    "host": "example.com",
    "port": 443,
    "expected_domain": "example.com",
    "expected_sans": ["example.com", "www.example.com"],
    "expected_expires_at": "2027-01-01T00:00:00+00:00",
    "timeout": 10,
}


def _patch_ssl_stack(cert_mock):
    mock_context = MagicMock()
    mock_ssock = MagicMock()
    mock_ssock.getpeercert.return_value = b"DER_CERT"
    mock_context.wrap_socket.return_value.__enter__ = MagicMock(return_value=mock_ssock)
    mock_context.wrap_socket.return_value.__exit__ = MagicMock(return_value=False)

    mock_sock = MagicMock()
    mock_sock.__enter__ = MagicMock(return_value=mock_sock)
    mock_sock.__exit__ = MagicMock(return_value=False)

    return mock_context, mock_sock, mock_ssock


@patch("ssl_verify_tls.x509")
@patch("ssl_verify_tls.ssl")
@patch("ssl_verify_tls.socket")
def test_all_checks_pass_verified_true(mock_socket, mock_ssl, mock_x509):
    cert_mock = _make_cert_mock(
        cn="example.com",
        sans=["example.com", "www.example.com"],
        expiry_dt=BASE_EXPIRY,
    )
    mock_x509.load_der_x509_certificate.return_value = cert_mock
    mock_x509.SubjectAlternativeName = ssl_verify_tls.x509.SubjectAlternativeName
    mock_x509.DNSName = ssl_verify_tls.x509.DNSName

    context, sock, ssock = _patch_ssl_stack(cert_mock)
    mock_ssl.create_default_context.return_value = context
    mock_socket.create_connection.return_value = sock

    result = verify_tls(BASE_PARAMS)

    assert result["status"] == "success"
    assert result["verified"] is True
    assert result["domain_match"] is True
    assert result["sans_match"] is True
    assert result["expiry_match"] is True


@patch("ssl_verify_tls.x509")
@patch("ssl_verify_tls.ssl")
@patch("ssl_verify_tls.socket")
def test_domain_not_in_sans_domain_match_false(mock_socket, mock_ssl, mock_x509):
    cert_mock = _make_cert_mock(
        cn="other.com",
        sans=["other.com", "www.other.com"],
        expiry_dt=BASE_EXPIRY,
    )
    mock_x509.load_der_x509_certificate.return_value = cert_mock
    mock_x509.SubjectAlternativeName = ssl_verify_tls.x509.SubjectAlternativeName
    mock_x509.DNSName = ssl_verify_tls.x509.DNSName

    context, sock, ssock = _patch_ssl_stack(cert_mock)
    mock_ssl.create_default_context.return_value = context
    mock_socket.create_connection.return_value = sock

    result = verify_tls(BASE_PARAMS)

    assert result["domain_match"] is False
    assert result["verified"] is False


@patch("ssl_verify_tls.x509")
@patch("ssl_verify_tls.ssl")
@patch("ssl_verify_tls.socket")
def test_missing_expected_san_sans_match_false(mock_socket, mock_ssl, mock_x509):
    cert_mock = _make_cert_mock(
        cn="example.com",
        sans=["example.com"],
        expiry_dt=BASE_EXPIRY,
    )
    mock_x509.load_der_x509_certificate.return_value = cert_mock
    mock_x509.SubjectAlternativeName = ssl_verify_tls.x509.SubjectAlternativeName
    mock_x509.DNSName = ssl_verify_tls.x509.DNSName

    context, sock, ssock = _patch_ssl_stack(cert_mock)
    mock_ssl.create_default_context.return_value = context
    mock_socket.create_connection.return_value = sock

    result = verify_tls(BASE_PARAMS)

    assert result["sans_match"] is False
    assert result["verified"] is False


@patch("ssl_verify_tls.x509")
@patch("ssl_verify_tls.ssl")
@patch("ssl_verify_tls.socket")
def test_expiry_mismatch_beyond_60s_expiry_match_false(mock_socket, mock_ssl, mock_x509):
    off_expiry = BASE_EXPIRY + timedelta(seconds=120)
    cert_mock = _make_cert_mock(
        cn="example.com",
        sans=["example.com", "www.example.com"],
        expiry_dt=off_expiry,
    )
    mock_x509.load_der_x509_certificate.return_value = cert_mock
    mock_x509.SubjectAlternativeName = ssl_verify_tls.x509.SubjectAlternativeName
    mock_x509.DNSName = ssl_verify_tls.x509.DNSName

    context, sock, ssock = _patch_ssl_stack(cert_mock)
    mock_ssl.create_default_context.return_value = context
    mock_socket.create_connection.return_value = sock

    result = verify_tls(BASE_PARAMS)

    assert result["expiry_match"] is False
    assert result["verified"] is False


@patch("ssl_verify_tls.x509")
@patch("ssl_verify_tls.ssl")
@patch("ssl_verify_tls.socket")
def test_expiry_within_60s_expiry_match_true(mock_socket, mock_ssl, mock_x509):
    close_expiry = BASE_EXPIRY + timedelta(seconds=30)
    cert_mock = _make_cert_mock(
        cn="example.com",
        sans=["example.com", "www.example.com"],
        expiry_dt=close_expiry,
    )
    mock_x509.load_der_x509_certificate.return_value = cert_mock
    mock_x509.SubjectAlternativeName = ssl_verify_tls.x509.SubjectAlternativeName
    mock_x509.DNSName = ssl_verify_tls.x509.DNSName

    context, sock, ssock = _patch_ssl_stack(cert_mock)
    mock_ssl.create_default_context.return_value = context
    mock_socket.create_connection.return_value = sock

    result = verify_tls(BASE_PARAMS)

    assert result["expiry_match"] is True


@patch("ssl_verify_tls.socket")
@patch("ssl_verify_tls.ssl")
def test_connection_error_returns_error_dict(mock_ssl, mock_socket):
    mock_socket.create_connection.side_effect = ConnectionRefusedError("Connection refused")
    mock_ssl.create_default_context.return_value = MagicMock()

    result = verify_tls(BASE_PARAMS)

    assert result["status"] == "error"
    assert result["verified"] is False
    assert "host" in result


@patch("ssl_verify_tls.ssl")
@patch("ssl_verify_tls.socket")
def test_ssl_error_returns_error_dict(mock_socket, mock_ssl):
    import ssl as real_ssl
    context = MagicMock()
    mock_ssl.create_default_context.return_value = context
    mock_ssl.SSLError = real_ssl.SSLError

    sock = MagicMock()
    sock.__enter__ = MagicMock(return_value=sock)
    sock.__exit__ = MagicMock(return_value=False)
    mock_socket.create_connection.return_value = sock

    context.wrap_socket.side_effect = real_ssl.SSLError("CERTIFICATE_VERIFY_FAILED")

    result = verify_tls(BASE_PARAMS)

    assert result["status"] == "error"
    assert result["verified"] is False


@patch("ssl_verify_tls.x509")
@patch("ssl_verify_tls.ssl")
@patch("ssl_verify_tls.socket")
def test_default_port_is_443(mock_socket, mock_ssl, mock_x509):
    cert_mock = _make_cert_mock(
        cn="example.com",
        sans=["example.com", "www.example.com"],
        expiry_dt=BASE_EXPIRY,
    )
    mock_x509.load_der_x509_certificate.return_value = cert_mock
    mock_x509.SubjectAlternativeName = ssl_verify_tls.x509.SubjectAlternativeName
    mock_x509.DNSName = ssl_verify_tls.x509.DNSName

    context, sock, ssock = _patch_ssl_stack(cert_mock)
    mock_ssl.create_default_context.return_value = context
    mock_socket.create_connection.return_value = sock

    params = {k: v for k, v in BASE_PARAMS.items() if k != "port"}
    verify_tls(params)

    args = mock_socket.create_connection.call_args[0][0]
    assert args[1] == 443


@patch("ssl_verify_tls.x509")
@patch("ssl_verify_tls.ssl")
@patch("ssl_verify_tls.socket")
def test_custom_timeout_used(mock_socket, mock_ssl, mock_x509):
    cert_mock = _make_cert_mock(
        cn="example.com",
        sans=["example.com", "www.example.com"],
        expiry_dt=BASE_EXPIRY,
    )
    mock_x509.load_der_x509_certificate.return_value = cert_mock
    mock_x509.SubjectAlternativeName = ssl_verify_tls.x509.SubjectAlternativeName
    mock_x509.DNSName = ssl_verify_tls.x509.DNSName

    context, sock, ssock = _patch_ssl_stack(cert_mock)
    mock_ssl.create_default_context.return_value = context
    mock_socket.create_connection.return_value = sock

    params = dict(BASE_PARAMS, timeout=5)
    verify_tls(params)

    call_kwargs = mock_socket.create_connection.call_args
    timeout_val = call_kwargs[1].get("timeout") or call_kwargs[0][1]
    assert timeout_val == 5
