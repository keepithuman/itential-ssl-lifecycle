import datetime
import json
import sys

import ssl_secrets_client


def expiry_sweep(params):
    secrets_backend = params["secrets_backend"]
    backend_config = params.get("backend_config", {})
    cert_index_path = params["cert_index_path"]
    alert_thresholds = params.get("alert_thresholds", [30, 14, 7, 1])

    try:
        index_result = ssl_secrets_client.retrieve(cert_index_path, secrets_backend, backend_config)
        certs_list = index_result["secret_data"]["certs"]

        expiring_certs = []
        now = datetime.datetime.now(datetime.timezone.utc)

        for cert in certs_list:
            cert_result = ssl_secrets_client.retrieve(cert["cert_ref"], secrets_backend, backend_config)
            expires_at_str = cert_result["secret_data"]["expires_at"]

            expires_at = datetime.datetime.fromisoformat(expires_at_str.replace("Z", "+00:00"))
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=datetime.timezone.utc)

            days_remaining = (expires_at - now).days

            threshold_breached = None
            for threshold in sorted(alert_thresholds):
                if days_remaining <= threshold:
                    threshold_breached = threshold
                    break

            if threshold_breached is not None:
                expiring_certs.append({
                    "domain": cert["domain"],
                    "cert_ref": cert["cert_ref"],
                    "expires_at": expires_at_str,
                    "days_remaining": days_remaining,
                    "threshold_breached": threshold_breached,
                    "needs_renewal": days_remaining <= 30,
                    "endpoints": cert.get("endpoints", []),
                })

        return {
            "status": "success",
            "total_checked": len(certs_list),
            "expiring_certs": expiring_certs,
        }

    except Exception as e:
        return {"status": "error", "error": str(e), "expiring_certs": []}


def main(params):
    return expiry_sweep(params)


if __name__ == "__main__":
    params = json.loads(sys.stdin.read())
    result = main(params)
    print(json.dumps(result))
