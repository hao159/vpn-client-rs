"""Only inside the disposable, networkless SoftEther 5.2.5192 image."""
import os
import secrets
import socket
import ssl
import subprocess as sp
import sys
import time
from pathlib import Path


def stage(label):
    print(label, flush=True)


def require(ok, label):
    if not ok:
        raise RuntimeError(label)


def run(*args):
    return sp.run(args, timeout=20, stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL).returncode


def listening():
    try:
        with socket.create_connection(("127.0.0.1", 5555), timeout=1):
            return True
    except OSError:
        return False


def certs():
    def openssl(*args):
        require(run("openssl", *args) == 0, "ephemeral certificate generation")

    openssl("req", "-new", "-x509", "-days", "1", "-newkey", "rsa:2048", "-noenc",
            "-subj", "/CN=Ephemeral CA", "-keyout", "issuer.key", "-out", "issuer.crt",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    for serial, name in enumerate(["server", "one", "two"], 2):
        openssl("req", "-new", "-newkey", "rsa:2048", "-noenc", "-subj", f"/CN={name}.test",
                "-keyout", f"{name}.key", "-out", "tmp.csr")
        eku = "serverAuth" if name == "server" else "clientAuth"
        Path("leaf.ext").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                                    f"extendedKeyUsage={eku}\n"
                                    f"subjectAltName=DNS:{name}.test\n")
        openssl("x509", "-req", "-in", "tmp.csr", "-CA", "issuer.crt", "-CAkey", "issuer.key",
                "-days", "1", "-set_serial", str(serial), "-extfile", "leaf.ext", "-out", f"{name}.crt")
        openssl("verify", "-x509_strict", "-purpose", "sslserver" if name == "server" else "sslclient",
                "-verify_hostname", f"{name}.test", "-CAfile", "issuer.crt", f"{name}.crt")
    Path("issuer.key").unlink()


def exercise():
    admin = secrets.token_hex(16)
    hub_admin = secrets.token_hex(16)

    def cmd(verb, *args, hub=False, initialize=False):
        # /HUB selects hub-level authentication, not the server's password.
        password = hub_admin if hub else admin
        switches = [] if initialize else [f"/PASSWORD:{password}"]
        if hub:
            switches.append("/HUB:FIXTURE")
        rc = run("/stock/vpncmd", "127.0.0.1:5555", "/SERVER", *switches, "/CMD", verb, *args)
        require(rc == 0, "stock setup: " + verb)
        stage("configured: " + verb)

    cmd("ServerPasswordSet", admin, initialize=True)
    cmd("ServerCertSet", "/LOADCERT:/tmp/fixture/server.crt", "/LOADKEY:/tmp/fixture/server.key")
    cmd("ProtoOptionsSet", "SSTP", "/NAME:Enabled", "/VALUE:yes")
    cmd("HubCreate", "FIXTURE", "/PASSWORD:" + hub_admin)
    cmd("SecureNatEnable", hub=True)
    for name in ("one", "two"):
        cmd("UserCreate", name, "/GROUP:none", "/REALNAME:none", "/NOTE:none", hub=True)
        cmd("UserCertSet", name, f"/LOADCERT:/tmp/fixture/{name}.crt", hub=True)
        Path(f"{name}.toml").write_text(f'''protocol = "sstp"
[sstp]
endpoint = "127.0.0.1:5555"
gateway_name = "server.test"
gateway_ca_file = "issuer.crt"
eap_identity = "{name}@FIXTURE"
eap_server_name = "server.test"
eap_ca_file = "issuer.crt"
cert_file = "{name}.crt"
key_file = "{name}.key"
routes = ["192.168.30.0/24"]
''')
    context = ssl.create_default_context(cafile="issuer.crt")
    with socket.create_connection(("127.0.0.1", 5555), timeout=5) as raw:
        with context.wrap_socket(raw, server_hostname="server.test") as conn:
            require(conn.getpeercert(True) == ssl.PEM_cert_to_DER_cert(Path("server.crt").read_text()), "TLS leaf")
    stage("verified: TLS server certificate")
    test = sp.run(["/fixture/consumer", "--ignored", "--exact", "softether_client_pair", "--nocapture"],
                  timeout=85, env={"VPNRS_STOCK_SSTP": "1"}, stdin=sp.DEVNULL,
                  stdout=sp.PIPE, stderr=sp.PIPE)
    expected = ["profile", "negotiated", "profile", "negotiated", "forward", "return", "disconnected"]
    seen = [label for line in test.stderr.splitlines() for label in set(expected)
            if line == ("phase: " + label).encode()]
    for phase in seen:
        stage("Rust: " + phase)
    require(test.returncode == 0 and seen == expected and
            test.stdout.count(b"test result: ok. 1 passed; 0 failed; 0 ignored;") == 1,
            "public client test incomplete")


def main():
    os.umask(0o077)
    require(Path.cwd() == Path("/tmp") and os.getuid() == 65534 and not listening()
            and [n for i, n in socket.if_nameindex()] == ["lo"], "namespace")
    # Use a private profile directory; the ordinary /tmp mode is intentionally refused.
    os.mkdir("/tmp/fixture", 0o700)
    os.chdir("/tmp/fixture")
    certs()
    stage("ephemeral PKI ready")
    require(run("/stock/vpnserver", "start") == 0, "stock startup")
    try:
        for _ in range(30):
            if listening():
                break
            time.sleep(0.5)
        require(listening(), "stock listener")
        exercise()
    finally:
        require(run("/stock/vpnserver", "stop") == 0 and not listening(), "teardown")
        stage("stock listener stopped")
    stage("PASS: two SoftEther 5.2.5192 SSTP clients, distinct IPv4 leases, UDP round trip and teardown")


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as exc:
        sys.exit("Fixture stopped: " + str(exc))
    except Exception as exc:
        sys.exit("Fixture stopped: " + type(exc).__name__)
