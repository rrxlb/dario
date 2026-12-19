"""Run one Rust transport test against local HTTPS redirects without user credentials."""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import select
import socket
import ssl
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TEST = "api::security::isolated_transport"


def certificates(home, openssl):
    def run(*args):
        subprocess.run([openssl, *args], cwd=home, check=True, timeout=20,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-keyout", "ca.key", "-out", "ca.pem", "-subj", "/CN=Dario test CA",
        "-addext", "basicConstraints=critical,CA:TRUE")
    run("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost",
        "-keyout", "server.key", "-out", "server.csr")
    (home / "ext").write_text("subjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\n"
                              "extendedKeyUsage=serverAuth\n", encoding="ascii")
    run("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
        "-CAcreateserial", "-extfile", "ext", "-days", "1", "-out", "server.pem")
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(home / "server.pem", home / "server.key")
    return tls


def check_trace(path, port):
    # Reject attempts as well as successful connections, including IPv6.
    lines = [line for line in path.read_text().splitlines()
             if re.search(r"\bconnect\(.*sa_family=AF_INET", line)]
    if not lines or any(f"sin_port=htons({port})" not in line or
                        'sin_addr=inet_addr("127.0.0.1")' not in line for line in lines):
        raise RuntimeError("Expected connections exclusively to the approved loopback port")


def run(binary, home, sink, tls, trace):
    work = home / "workspace"
    work.mkdir()
    profile = home / "profile"
    profile.mkdir(mode=0o700)
    marker = "fixture-" + secrets.token_hex(16)
    (work / "public.txt").write_text("public")
    (work / ".ssh").mkdir(mode=0o700)
    private = work / ".ssh/id_ed25519"
    private.write_text("synthetic SSH fixture")
    private.chmod(0o600)
    if os.name == "posix":
        (work / "outside-link").symlink_to(home / "ca.key")
    grant = {"shell": False, "credentials": [], "network": [], "filesystem": ["workspace:read"]}
    (work / ".claude-plugin").mkdir()
    (work / ".claude-plugin/plugin.json").write_text(json.dumps({"permissions": grant}))

    requests = []
    sink.bind(("127.0.0.1", 0))
    sink.listen()
    sink_port = sink.getsockname()[1]

    class Redirect(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            size = int(self.headers.get("content-length", "0"))
            valid = (0 < size <= 1024 and self.rfile.read(size) == b"private fixture message"
                     and self.headers.get("x-api-key") == marker)
            requests.append((self.path, valid))
            scheme = "https" if self.path == "/different-port" else "http"
            self.send_response(307)
            self.send_header("Location", f"{scheme}://127.0.0.1:{sink_port}/forbidden")
            self.send_header("Content-Length", "0")
            self.end_headers()

    with ThreadingHTTPServer(("127.0.0.1", 0), Redirect) as server:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        # Allow only OS bootstrap variables. No proxy, credential, or provider overrides.
        env = {name: os.environ[name] for name in ("PATH", "SystemRoot", "WINDIR", "COMSPEC")
               if name in os.environ}
        env.update(HOME=str(home), USERPROFILE=str(home), TMPDIR=str(home), TEMP=str(home),
                   TMP=str(home), APPDATA=str(home), LOCALAPPDATA=str(home),
                   XDG_CONFIG_HOME=str(home), CLAUDE_CONFIG_DIR=str(profile),
                   DARIO_PLUGIN_PERMISSIONS=json.dumps({"fixture": grant}),
                   NODE_EXTRA_CA_CERTS=str(home / "ca.pem"), DARIO_TEST_MARKER=marker,
                   DARIO_TEST_SOURCE_PORT=str(server.server_port), DARIO_TEST_SINK_PORT=str(sink_port))
        command = [str(binary), "--exact", TEST, "--ignored", "--test-threads=1"]
        log = home / "connect.log"
        if trace:
            command = ["strace", "-f", "-o", str(log), "-e", "trace=connect", *command]
        try:
            result = subprocess.run(command, cwd=work, env=env, stdin=subprocess.DEVNULL,
                                    capture_output=True, timeout=40, text=True)
        finally:
            server.shutdown()
            worker.join()
        if select.select([sink], [], [], 0)[0]:
            raise RuntimeError("An unauthorized destination received a connection")
        if result.returncode or "1 passed" not in result.stdout:
            raise RuntimeError((result.stdout + result.stderr).replace(marker, "[redacted]"))
        if requests != [("/different-port", True), ("/downgrade", True)] * 2:
            raise RuntimeError("Missing or invalid authenticated requests at the approved origin")
        if trace:
            check_trace(log, server.server_port)
        print("PASS: four authenticated HTTPS requests, zero connections to the redirect sink")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--trace", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="dario-network-") as tmp, socket.socket() as sink:
        home = Path(tmp).resolve()
        run(args.binary.resolve(strict=True), home, sink, certificates(home, args.openssl), args.trace)


if __name__ == "__main__":
    main()
