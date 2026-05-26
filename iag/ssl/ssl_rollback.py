import json
import sys


def rollback_endpoint(params):
    endpoint_type = params["endpoint_type"]
    endpoint_config = params["endpoint_config"]
    cert_path_prefix = params["cert_path_prefix"]
    domain = params["domain"]
    secrets_backend = params["secrets_backend"]
    backend_config = params.get("backend_config", {})

    try:
        import ssl_secrets_client
        import ssl_deploy_nginx
        import ssl_deploy_f5

        cert_ref = f"{cert_path_prefix}/{domain}/cert"
        key_ref = f"{cert_path_prefix}/{domain}/key"

        prev_cert = ssl_secrets_client.rollback(cert_ref, secrets_backend, backend_config)
        prev_key = ssl_secrets_client.rollback(key_ref, secrets_backend, backend_config)

        version_restored = prev_cert.get("version")

        ssl_secrets_client.store(cert_ref, prev_cert["secret_data"], secrets_backend, backend_config)
        ssl_secrets_client.store(key_ref, prev_key["secret_data"], secrets_backend, backend_config)

        deploy_params = {
            **endpoint_config,
            "cert_ref": cert_ref,
            "key_ref": key_ref,
            "secrets_backend": secrets_backend,
            "backend_config": backend_config,
        }

        if endpoint_type == "nginx":
            ssl_deploy_nginx.deploy_nginx(deploy_params)
        elif endpoint_type == "f5":
            ssl_deploy_f5.deploy_f5(deploy_params)
        else:
            raise ValueError(f"Unknown endpoint_type: {endpoint_type}")

        host = endpoint_config.get("host") or endpoint_config.get("f5_host")
        return {
            "status": "success",
            "rolled_back": True,
            "version_restored": version_restored,
            "endpoint_type": endpoint_type,
            "host": host,
        }

    except Exception as e:
        return {"status": "error", "rolled_back": False, "error": str(e)}


def main(params):
    return rollback_endpoint(params)


if __name__ == "__main__":
    params = json.loads(sys.stdin.read())
    result = main(params)
    print(json.dumps(result))
