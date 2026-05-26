import json
import sys

import requests

import ssl_secrets_client


def deploy_f5(params):
    f5_host = params["f5_host"]
    f5_user = params.get("f5_user", "admin")
    f5_pass_ref = params["f5_pass_ref"]
    cert_ref = params["cert_ref"]
    key_ref = params["key_ref"]
    cert_name = params["cert_name"]
    ssl_profile_name = params["ssl_profile_name"]
    partition = params.get("partition", "Common")
    verify_ssl = params.get("verify_ssl", False)
    secrets_backend = params["secrets_backend"]
    backend_config = params.get("backend_config", {})

    try:
        pass_result = ssl_secrets_client.retrieve(f5_pass_ref, secrets_backend, backend_config)
        f5_password = pass_result["secret_data"]["password"]

        cert_result = ssl_secrets_client.retrieve(cert_ref, secrets_backend, backend_config)
        cert_pem = cert_result["secret_data"]["cert_pem"]

        key_result = ssl_secrets_client.retrieve(key_ref, secrets_backend, backend_config)
        key_pem = key_result["secret_data"]["private_key_pem"]

        base_url = f"https://{f5_host}/mgmt/tm"
        auth = (f5_user, f5_password)

        requests.post(
            f"{base_url}/sys/crypto/cert",
            json={"command": "install", "name": f"/{partition}/{cert_name}", "from-editor": cert_pem},
            auth=auth,
            verify=verify_ssl,
        )

        requests.post(
            f"{base_url}/sys/crypto/key",
            json={"command": "install", "name": f"/{partition}/{cert_name}", "from-editor": key_pem},
            auth=auth,
            verify=verify_ssl,
        )

        requests.patch(
            f"{base_url}/ltm/profile/client-ssl/~{partition}~{ssl_profile_name}",
            json={
                "cert": f"/{partition}/{cert_name}.crt",
                "key": f"/{partition}/{cert_name}.key",
            },
            auth=auth,
            verify=verify_ssl,
        )

        return {
            "status": "success",
            "f5_host": f5_host,
            "deployed": True,
            "cert_name": cert_name,
            "profile_updated": True,
        }

    except Exception as e:
        return {"status": "error", "f5_host": f5_host, "deployed": False, "error": str(e)}


def main(params):
    return deploy_f5(params)


if __name__ == "__main__":
    params = json.loads(sys.stdin.read())
    result = main(params)
    print(json.dumps(result))
