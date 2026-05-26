import io
import json
import sys

import paramiko

import ssl_secrets_client


def deploy_nginx(params):
    host = params["host"]
    port = params.get("port", 22)
    ssh_user = params.get("ssh_user", "root")
    ssh_key_ref = params["ssh_key_ref"]
    cert_ref = params["cert_ref"]
    key_ref = params["key_ref"]
    cert_path = params["cert_path"]
    key_path = params["key_path"]
    chain_path = params["chain_path"]
    nginx_reload_cmd = params.get("nginx_reload_cmd", "systemctl reload nginx")
    secrets_backend = params["secrets_backend"]
    backend_config = params.get("backend_config", {})

    try:
        ssh_key_result = ssl_secrets_client.retrieve(ssh_key_ref, secrets_backend, backend_config)
        ssh_key_pem = ssh_key_result["secret_data"]["ssh_key_pem"]

        cert_result = ssl_secrets_client.retrieve(cert_ref, secrets_backend, backend_config)
        cert_pem = cert_result["secret_data"]["cert_pem"]
        chain_pem = cert_result["secret_data"]["chain_pem"]

        key_result = ssl_secrets_client.retrieve(key_ref, secrets_backend, backend_config)
        private_key_pem = key_result["secret_data"]["private_key_pem"]

        pkey = paramiko.RSAKey(file_obj=io.StringIO(ssh_key_pem))

        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(host, port, ssh_user, pkey=pkey)

        sftp = client.open_sftp()
        sftp.open(cert_path, "w").write(cert_pem)
        sftp.open(key_path, "w").write(private_key_pem)
        sftp.open(chain_path, "w").write(chain_pem)
        sftp.chmod(key_path, 0o600)

        stdin, stdout, stderr = client.exec_command(nginx_reload_cmd)
        exit_status = stdout.channel.recv_exit_status()

        sftp.close()
        client.close()

        return {"status": "success", "host": host, "deployed": True, "reload_status": exit_status}

    except Exception as e:
        return {"status": "error", "host": host, "deployed": False, "error": str(e)}


def main(params):
    return deploy_nginx(params)


if __name__ == "__main__":
    params = json.loads(sys.stdin.read())
    result = main(params)
    print(json.dumps(result))
