import json
import socket
import ssl
import sys
from datetime import datetime, timezone

from cryptography import x509
from cryptography.x509.oid import NameOID


def verify_tls(params):
    host = params["host"]
    port = params.get("port", 443)
    expected_domain = params.get("expected_domain", "")
    expected_sans = params.get("expected_sans", [])
    expected_expires_at = params.get("expected_expires_at", "")
    timeout = params.get("timeout", 10)

    try:
        context = ssl.create_default_context()

        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                der_cert = ssock.getpeercert(binary_form=True)

        cert = x509.load_der_x509_certificate(der_cert)

        cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        served_cn = cn_attrs[0].value if cn_attrs else ""

        try:
            san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            served_sans = san_ext.value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            served_sans = []

        try:
            cert_expiry = cert.not_valid_after_utc
        except AttributeError:
            cert_expiry = cert.not_valid_after.replace(tzinfo=timezone.utc)

        cert_expiry_iso = cert_expiry.isoformat()

        domain_match = expected_domain in served_sans or expected_domain == served_cn
        sans_match = all(s in served_sans for s in expected_sans)

        expiry_match = False
        if expected_expires_at:
            expected_dt = datetime.fromisoformat(expected_expires_at.replace("Z", "+00:00"))
            if expected_dt.tzinfo is None:
                expected_dt = expected_dt.replace(tzinfo=timezone.utc)
            expiry_match = abs((cert_expiry - expected_dt).total_seconds()) <= 60
        else:
            expiry_match = True

        verified = domain_match and sans_match and expiry_match

        return {
            "status": "success",
            "verified": verified,
            "served_subject": served_cn,
            "served_sans": list(served_sans),
            "served_expires_at": cert_expiry_iso,
            "domain_match": domain_match,
            "sans_match": sans_match,
            "expiry_match": expiry_match,
            "host": host,
            "port": port,
        }

    except Exception as e:
        return {"status": "error", "verified": False, "host": host, "error": str(e)}


def main(params):
    return verify_tls(params)


if __name__ == "__main__":
    params = json.loads(sys.stdin.read())
    result = main(params)
    print(json.dumps(result))
