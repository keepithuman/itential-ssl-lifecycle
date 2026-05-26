import json
import sys


def _vault_client(backend_config):
    import hvac
    client = hvac.Client(url=backend_config["url"])
    if "token" in backend_config:
        client.token = backend_config["token"]
    else:
        client.auth.approle.login(
            role_id=backend_config["role_id"],
            secret_id=backend_config["secret_id"],
        )
    return client


def store(secret_path, secret_data, secrets_backend, backend_config):
    if secrets_backend == "vault":
        client = _vault_client(backend_config)
        mount = backend_config.get("mount", "secret")
        resp = client.secrets.kv.v2.create_or_update_secret(
            path=secret_path,
            secret=secret_data,
            mount_point=mount,
        )
        version = resp["data"]["version"]
        return {"status": "success", "version": version}

    elif secrets_backend == "cyberark":
        import requests
        url = backend_config["url"]
        safe = backend_config.get("safe", "SSL_Certs")
        headers = {"Content-Type": "application/json", "Authorization": f"Bearer {backend_config['token']}"}
        payload = {
            "name": secret_path,
            "safeName": safe,
            "secret": json.dumps(secret_data),
        }
        resp = requests.post(f"{url}/PasswordVault/API/Accounts", json=payload, headers=headers)
        resp.raise_for_status()
        data = resp.json()
        return {"status": "success", "version": data.get("id")}

    elif secrets_backend == "aws":
        import boto3
        from botocore.exceptions import ClientError
        kwargs = {"region_name": backend_config.get("region")}
        if "access_key_id" in backend_config:
            kwargs["aws_access_key_id"] = backend_config["access_key_id"]
        if "secret_access_key" in backend_config:
            kwargs["aws_secret_access_key"] = backend_config["secret_access_key"]
        client = boto3.client("secretsmanager", **kwargs)
        secret_string = json.dumps(secret_data)
        try:
            resp = client.put_secret_value(SecretId=secret_path, SecretString=secret_string)
            return {"status": "success", "version": resp.get("VersionId")}
        except ClientError as e:
            if e.response["Error"]["Code"] == "ResourceNotFoundException":
                resp = client.create_secret(Name=secret_path, SecretString=secret_string)
                return {"status": "success", "version": resp.get("VersionId")}
            raise

    else:
        raise ValueError(f"Unknown secrets backend: {secrets_backend}")


def retrieve(secret_path, secrets_backend, backend_config, version=None):
    if secrets_backend == "vault":
        client = _vault_client(backend_config)
        mount = backend_config.get("mount", "secret")
        kwargs = {"path": secret_path, "mount_point": mount}
        if version is not None:
            kwargs["version"] = version
        resp = client.secrets.kv.v2.read_secret_version(**kwargs)
        data = resp["data"]["data"]
        ver = resp["data"]["metadata"]["version"]
        return {"status": "success", "secret_data": data, "version": ver}

    elif secrets_backend == "cyberark":
        import requests
        ccp_url = backend_config["ccp_url"]
        params = {
            "AppID": backend_config.get("app_id"),
            "Safe": backend_config.get("safe", "SSL_Certs"),
            "Object": secret_path,
        }
        cert = backend_config.get("client_cert")
        resp = requests.get(
            f"{ccp_url}/AIMWebService/api/Accounts",
            params=params,
            cert=cert,
        )
        resp.raise_for_status()
        data = resp.json()
        return {
            "status": "success",
            "secret_data": {"value": data.get("Content")},
            "version": data.get("Version"),
        }

    elif secrets_backend == "aws":
        import boto3
        kwargs = {"region_name": backend_config.get("region")}
        if "access_key_id" in backend_config:
            kwargs["aws_access_key_id"] = backend_config["access_key_id"]
        if "secret_access_key" in backend_config:
            kwargs["aws_secret_access_key"] = backend_config["secret_access_key"]
        client = boto3.client("secretsmanager", **kwargs)
        get_kwargs = {"SecretId": secret_path}
        if version is not None:
            get_kwargs["VersionId"] = version
        resp = client.get_secret_value(**get_kwargs)
        secret_data = json.loads(resp["SecretString"])
        return {"status": "success", "secret_data": secret_data, "version": resp.get("VersionId")}

    else:
        raise ValueError(f"Unknown secrets backend: {secrets_backend}")


def rollback(secret_path, secrets_backend, backend_config):
    if secrets_backend == "vault":
        client = _vault_client(backend_config)
        mount = backend_config.get("mount", "secret")
        meta = client.secrets.kv.v2.read_secret_metadata(path=secret_path, mount_point=mount)
        current_version = meta["data"]["current_version"]
        if current_version <= 1:
            raise ValueError("No previous version to roll back to")
        return retrieve(secret_path, "vault", backend_config, version=current_version - 1)

    elif secrets_backend == "cyberark":
        import requests
        url = backend_config["url"]
        headers = {"Authorization": f"Bearer {backend_config['token']}"}
        resp = requests.get(
            f"{url}/PasswordVault/API/Accounts/{secret_path}/Password/History",
            headers=headers,
        )
        resp.raise_for_status()
        history = resp.json()
        if not history:
            raise ValueError("No password history available for rollback")
        previous = history[0]
        return {
            "status": "success",
            "secret_data": {"value": previous.get("Content")},
            "version": previous.get("Version"),
        }

    elif secrets_backend == "aws":
        import boto3
        kwargs = {"region_name": backend_config.get("region")}
        if "access_key_id" in backend_config:
            kwargs["aws_access_key_id"] = backend_config["access_key_id"]
        if "secret_access_key" in backend_config:
            kwargs["aws_secret_access_key"] = backend_config["secret_access_key"]
        client = boto3.client("secretsmanager", **kwargs)
        resp = client.get_secret_value(SecretId=secret_path, VersionStage="AWSPREVIOUS")
        secret_data = json.loads(resp["SecretString"])
        return {"status": "success", "secret_data": secret_data, "version": resp.get("VersionId")}

    else:
        raise ValueError(f"Unknown secrets backend: {secrets_backend}")


def main(params):
    action = params.get("action")
    secret_path = params.get("secret_path")
    secrets_backend = params.get("secrets_backend")
    backend_config = params.get("backend_config", {})

    if action == "store":
        return store(secret_path, params.get("secret_data", {}), secrets_backend, backend_config)
    elif action == "retrieve":
        return retrieve(secret_path, secrets_backend, backend_config, version=params.get("version"))
    elif action == "rollback":
        return rollback(secret_path, secrets_backend, backend_config)
    else:
        raise ValueError(f"Unknown action: {action}")


if __name__ == "__main__":
    params = json.loads(sys.stdin.read())
    result = main(params)
    print(json.dumps(result))
