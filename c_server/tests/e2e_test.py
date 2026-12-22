#!/usr/bin/env python3
"""
SHE (Secure HTTP Engine) End-to-End Security, Protocol & TLS Regression Suite.
Runs isolated ephemeral ./she processes on high loopback ports and cleans up
all child processes and temporary artifacts deterministically.
"""

import argparse
import base64
import concurrent.futures
import hashlib
import http.server
import json
import os
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request


C_SERVER_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SHE_BIN = os.path.join(C_SERVER_DIR, "she")
TEST_USER = "e2e_admin"
TEST_PASS = "e2e_StrongPass!2026"


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port_ready(port: int, timeout: float = 5.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"Timed out waiting for 127.0.0.1:{port} to listen")


def raw_http_request(port: int, payload: bytes, timeout: float = 5.0) -> tuple[int, dict[str, str], bytes]:
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(payload)
        return read_http_response(sock)


def read_http_response(sock: socket.socket) -> tuple[int, dict[str, str], bytes]:
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf.extend(chunk)
    sep = buf.find(b"\r\n\r\n")
    if sep == -1:
        raise AssertionError(f"Malformed HTTP response (no CRLFCRLF): {bytes(buf[:200])!r}")

    header_bytes = bytes(buf[:sep]).decode("latin1")
    rest = bytearray(buf[sep + 4 :])

    lines = header_bytes.split("\r\n")
    status_parts = lines[0].split(" ", 2)
    status_code = int(status_parts[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()

    content_len = int(headers.get("content-length", "0"))
    while len(rest) < content_len:
        chunk = sock.recv(min(65536, max(4096, content_len - len(rest))))
        if not chunk:
            break
        rest.extend(chunk)

    return status_code, headers, bytes(rest[:content_len])


def basic_auth_header(user: str, password: str) -> str:
    token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    return f"Basic {token}"


def start_she(conf_path: str, http_port: int, tls_port: int = 0, env_overrides: dict[str, str] | None = None) -> subprocess.Popen:
    env = os.environ.copy()
    env.pop("SHE_AUTH_USER", None)
    env.pop("SHE_AUTH_PASS", None)
    if env_overrides:
        env.update(env_overrides)

    cmd = [SHE_BIN, "-c", conf_path, "-p", str(http_port)]
    if tls_port > 0:
        cmd.extend(["-S", str(tls_port)])

    proc = subprocess.Popen(
        cmd,
        cwd=C_SERVER_DIR,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    wait_port_ready(http_port)
    if tls_port > 0:
        wait_port_ready(tls_port)
    return proc


def stop_proc(proc: subprocess.Popen | None) -> None:
    if proc is None:
        return
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2)


def write_test_conf(tmp_dir: str, port: int, extra_lines: list[str], bind_ip: str = "127.0.0.1") -> str:
    src_conf = os.path.join(C_SERVER_DIR, "she.conf")
    with open(src_conf, "r", encoding="utf-8") as f:
        lines = f.read().splitlines()

    filtered = []
    skip_prefixes = (
        "server.port",
        "server.bind",
        "server.read-timeout",
        "vhost.map",
        "ssl.enable",
        "ssl.tls-port",
        "ssl.cert",
        "ssl.key",
        "ssl.client-ca",
        "ssl.crl-file",
        "ssl.verify-client",
        "ssl.require-spiffe-prefix",
        "auth.mtls-allow",
        "proxy.enable",
        "proxy.path",
        "proxy.backend",
        "proxy.pool-size",
        "proxy.fail-cooldown",
        "fastcgi.enable",
        "fastcgi.path",
        "fastcgi.backend",
        "fastcgi.fail-cooldown",
        "http2.enable",
        "security.rate-limit-rate",
        "security.rate-limit-burst",
    )
    has_docroot_override = any(l.strip().startswith("server.document-root") for l in extra_lines)
    for line in lines:
        stripped = line.strip()
        if any(stripped.startswith(p) for p in skip_prefixes):
            continue
        if has_docroot_override and stripped.startswith("server.document-root"):
            continue
        filtered.append(line)

    filtered.extend(
        [
            f"server.port = {port}",
            f'server.bind = "{bind_ip}"',
            "server.read-timeout = 2",
            "security.rate-limit-rate = 40.0",
            "security.rate-limit-burst = 30.0",
        ]
    )
    filtered.extend(extra_lines)

    out_path = os.path.join(tmp_dir, f"she_e2e_{port}.conf")
    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(filtered) + "\n")
    return out_path


def assert_eq(actual, expected, msg: str) -> None:
    if actual != expected:
        raise AssertionError(f"{msg}: expected {expected!r}, got {actual!r}")


def test_fail_closed_defaults(tmp_dir: str) -> None:
    port = pick_free_port()
    conf = write_test_conf(tmp_dir, port, [])
    proc = start_she(conf, port, env_overrides={})
    try:
        code, _, _ = raw_http_request(port, b"GET /index.html HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        assert_eq(code, 200, "public /index.html accessible when SHE_AUTH_* unset")

        for path in ("/secure/", "/server-status?json", "/metrics", "/tc-status?json=1"):
            req = f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".encode("ascii")
            c, hdrs, _ = raw_http_request(port, req)
            assert_eq(c, 401, f"fail-closed anonymous 401 on {path}")
            assert "www-authenticate" in hdrs, f"WWW-Authenticate header present on {path}"

        # Guessed credentials must NOT succeed when SHE_AUTH_USER/PASS are unset
        bad_auth = basic_auth_header("admin", "admin123")
        req = (
            f"GET /secure/ HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {bad_auth}\r\nConnection: close\r\n\r\n"
        ).encode("ascii")
        c, _, _ = raw_http_request(port, req)
        assert_eq(c, 401, "fail-closed rejects guessed credentials when SHE_AUTH_* unset")

        # Public K8s probes remain open
        for probe in ("/cloud-mesh/healthz", "/cloud-mesh/readyz"):
            req = f"GET {probe} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".encode("ascii")
            c, _, _ = raw_http_request(port, req)
            assert_eq(c, 200, f"public probe {probe} stays 200")
    finally:
        stop_proc(proc)
    print("  [PASS] Fail-closed Basic Auth & public K8s probes")


def generate_self_signed_cert(tmp_dir: str) -> tuple[str, str]:
    cert_path = os.path.join(tmp_dir, "e2e_cert.pem")
    key_path = os.path.join(tmp_dir, "e2e_key.pem")
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-keyout",
            key_path,
            "-out",
            cert_path,
            "-days",
            "2",
            "-nodes",
            "-subj",
            "/CN=127.0.0.1",
            "-addext",
            "subjectAltName=IP:127.0.0.1,DNS:localhost",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return cert_path, key_path


def test_tls_auth_vhost_and_protocol(tmp_dir: str) -> None:
    http_port = pick_free_port()
    tls_port = pick_free_port()
    cert_path, key_path = generate_self_signed_cert(tmp_dir)

    # Create temporary external vhost directory inside tmp_dir (outside ./www)
    external_vhost_dir = os.path.join(tmp_dir, "external_vhost")
    os.makedirs(external_vhost_dir, exist_ok=True)
    with open(os.path.join(external_vhost_dir, "index.html"), "w", encoding="utf-8") as f:
        f.write("<html><body>External Private Vault OK</body></html>\n")

    vhost_map = (
        f"slash.local:./www/secure/,"
        f"dot.local:./www/secure/.,"
        f"ext.local:{external_vhost_dir},"
        f"tagged.local:./www/docs:auth,"
        f"pub.local:./www/docs:public"
    )
    conf = write_test_conf(
        tmp_dir,
        http_port,
        [
            f'vhost.map = "{vhost_map}"',
            "ssl.enable = 1",
            f"ssl.tls-port = {tls_port}",
            f'ssl.cert = "{cert_path}"',
            f'ssl.key = "{key_path}"',
        ],
    )

    proc = start_she(
        conf,
        http_port,
        tls_port=tls_port,
        env_overrides={"SHE_AUTH_USER": TEST_USER, "SHE_AUTH_PASS": TEST_PASS},
    )
    auth_hdr = basic_auth_header(TEST_USER, TEST_PASS)

    try:
        # 1. VHost canonicalization & :auth / :public tags
        for host in ("slash.local", "dot.local", "ext.local", "tagged.local"):
            req = f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("ascii")
            c, _, _ = raw_http_request(http_port, req)
            assert_eq(c, 401, f"vhost {host} requires auth anonymously")

            req_ok = (
                f"GET / HTTP/1.1\r\nHost: {host}\r\nAuthorization: {auth_hdr}\r\nConnection: close\r\n\r\n"
            ).encode("ascii")
            c_ok, _, _ = raw_http_request(http_port, req_ok)
            assert_eq(c_ok, 200, f"vhost {host} serves 200 with Basic Auth")

        c_pub, _, _ = raw_http_request(http_port, b"GET / HTTP/1.1\r\nHost: pub.local\r\nConnection: close\r\n\r\n")
        assert_eq(c_pub, 200, "vhost pub.local (:public) stays anonymous 200")

        # 2. Protected admin/metrics/action endpoints
        for endpoint in ("/server-status?json", "/metrics", "/metrics-json", "/ssl-status?json=1", "/tc-status?json=1", "/mesh/announce"):
            c_anon, _, _ = raw_http_request(
                http_port, f"GET {endpoint} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".encode("ascii")
            )
            assert_eq(c_anon, 401, f"endpoint {endpoint} rejects anonymous requests")
            c_auth, _, _ = raw_http_request(
                http_port,
                f"GET {endpoint} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {auth_hdr}\r\nConnection: close\r\n\r\n".encode(
                    "ascii"
                ),
            )
            assert_eq(c_auth, 200, f"endpoint {endpoint} succeeds with Basic Auth")

        # 3. Simultaneous HTTP vs Native OpenSSL HTTPS checks
        _, _, http_ssl_body = raw_http_request(
            http_port,
            f"GET /ssl-status?json=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {auth_hdr}\r\nConnection: close\r\n\r\n".encode(
                "ascii"
            ),
        )
        http_ssl_json = json.loads(http_ssl_body.decode("utf-8"))
        assert_eq(http_ssl_json["listener_tls"], True, "HTTP reports TLS listener active")
        assert_eq(http_ssl_json["tls_port"], tls_port, "HTTP reports configured tls_port")
        assert_eq(http_ssl_json["connection_encrypted"], False, "plaintext HTTP connection_encrypted is False")

        ctx = ssl.create_default_context(cafile=cert_path)
        ctx.set_alpn_protocols(["http/1.1"])
        with socket.create_connection(("127.0.0.1", tls_port), timeout=5) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname="127.0.0.1") as ssock:
                assert ssock.version() in ("TLSv1.2", "TLSv1.3"), f"unexpected TLS version {ssock.version()}"
                assert_eq(ssock.selected_alpn_protocol(), "http/1.1", "ALPN negotiates http/1.1")

                # HTTPS static file exact byte comparison
                ssock.sendall(b"GET /style.css HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                c_tls, _, body_tls = read_http_response(ssock)
                assert_eq(c_tls, 200, "HTTPS /style.css returns 200")
                with open(os.path.join(C_SERVER_DIR, "www", "style.css"), "rb") as disk_f:
                    assert_eq(body_tls, disk_f.read(), "HTTPS static file transfer matches disk byte-for-byte")

                # Keep-Alive second request on same TLS socket: /ssl-status?json=1 with Basic Auth
                ssock.sendall(
                    f"GET /ssl-status?json=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {auth_hdr}\r\nConnection: close\r\n\r\n".encode(
                        "ascii"
                    )
                )
                c_tls2, _, tls_json_body = read_http_response(ssock)
                assert_eq(c_tls2, 200, "HTTPS Keep-Alive /ssl-status?json=1 returns 200")
                tls_json = json.loads(tls_json_body.decode("utf-8"))
                assert_eq(tls_json["listener_tls"], True, "HTTPS reports listener_tls True")
                assert_eq(tls_json["cert_loaded"], True, "HTTPS reports cert_loaded True")
                assert_eq(tls_json["connection_encrypted"], True, "HTTPS reports connection_encrypted True")
                assert_eq(tls_json["tls_termination"], "native-openssl", "HTTPS reports native-openssl termination")

        print("  [PASS] Native OpenSSL TLS 1.2/1.3 listener, VHost canonicalization & Basic Auth")

        # 4. Request smuggling + Range + HTTP Pipelining
        smug_code, _, _ = raw_http_request(
            http_port,
            b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\nConnection: close\r\n\r\n0\r\n\r\n",
        )
        assert_eq(smug_code, 400, "Transfer-Encoding request rejected with 400")

        rng_code, _, rng_body = raw_http_request(
            http_port,
            b"GET /style.css HTTP/1.1\r\nHost: 127.0.0.1\r\nRange: bytes=0-9\r\nConnection: close\r\n\r\n",
        )
        assert_eq(rng_code, 206, "valid Range bytes=0-9 returns 206 Partial Content")
        with open(os.path.join(C_SERVER_DIR, "www", "style.css"), "rb") as disk_f:
            assert_eq(rng_body, disk_f.read(10), "Range 0-9 body matches first 10 bytes")

        bad_rng_code, _, _ = raw_http_request(
            http_port,
            b"GET /style.css HTTP/1.1\r\nHost: 127.0.0.1\r\nRange: bytes=5-2\r\nConnection: close\r\n\r\n",
        )
        assert_eq(bad_rng_code, 416, "unsatisfiable Range bytes=5-2 returns 416")

        with socket.create_connection(("127.0.0.1", http_port), timeout=5) as sock:
            pipelined = (
                b"GET /data.json HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
                b"GET /readme.txt HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
            )
            sock.sendall(pipelined)
            raw = bytearray()
            while True:
                chunk = sock.recv(8192)
                if not chunk:
                    break
                raw.extend(chunk)
            assert raw.count(b"HTTP/1.1 200 OK") == 2, f"expected 2 pipelined 200 responses, got {raw.count(b'HTTP/1.1 200 OK')}"

        # POST /index.html must return 405 and force Connection: close to prevent body desync
        post_code, post_hdrs, _ = raw_http_request(
            http_port,
            b"POST /index.html HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 10\r\n\r\nhello",
        )
        assert_eq(post_code, 405, "POST /index.html returns 405 Method Not Allowed")
        assert_eq(post_hdrs.get("connection"), "close", "405 forces Connection: close to guard Keep-Alive stream")

        print("  [PASS] HTTP smuggling guard, Range 206/416, Keep-Alive pipelining & 405 close")

        # 5. Slowloris active trickle attack -> must return 408 Request Timeout
        with socket.create_connection(("127.0.0.1", http_port), timeout=6) as slow:
            slow.sendall(b"GET /index.html HTTP/1.1\r\nHost: 127.0.0.1\r\n")
            resp_data = bytearray()
            got_timeout = False
            for idx in range(6):
                time.sleep(0.65)
                try:
                    slow.sendall(f"X-Slow-{idx}: keep\r\n".encode("ascii"))
                except OSError:
                    break
                slow.settimeout(0.05)
                try:
                    chunk = slow.recv(4096)
                    if chunk:
                        resp_data.extend(chunk)
                        if b"408 Request Timeout" in resp_data:
                            got_timeout = True
                            break
                except socket.timeout:
                    pass
                finally:
                    slow.settimeout(6)
            if not got_timeout:
                slow.settimeout(3)
                try:
                    while True:
                        chunk = slow.recv(4096)
                        if not chunk:
                            break
                        resp_data.extend(chunk)
                        if b"408 Request Timeout" in resp_data:
                            got_timeout = True
                            break
                except OSError:
                    pass
            assert got_timeout, f"Slowloris trickle should trigger 408 Request Timeout, got: {bytes(resp_data)!r}"

        print("  [PASS] Slowloris header-trickle timeout (408 Request Timeout)")

        # 6. Token-bucket rate limiter (429 Too Many Requests on burst > 30)
        got_429 = False
        with socket.create_connection(("127.0.0.1", http_port), timeout=5) as rl_sock:
            for i in range(55):
                rl_sock.sendall(b"GET /readme.txt HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                code_rl, _, _ = read_http_response(rl_sock)
                if code_rl == 429:
                    got_429 = True
                    break
        assert got_429, "Burst exceeding 30 tokens must trigger 429 Too Many Requests"
        print("  [PASS] Per-IP token-bucket rate limiter (429 Too Many Requests)")

    finally:
        stop_proc(proc)


def test_studio_control_plane(base_url: str) -> None:
    def fetch_json(path: str, headers: dict[str, str] | None = None) -> tuple[int, dict]:
        req = urllib.request.Request(f"{base_url}{path}", headers=headers or {})
        try:
            with urllib.request.urlopen(req, timeout=3) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8"))

    status_code, status_payload = fetch_json("/api/c-server/status")
    assert_eq(status_code, 200, "GET /api/c-server/status returns 200")
    for sensitive_key in ("logs", "docRoot", "pid"):
        assert sensitive_key not in status_payload, f"anonymous status leaked {sensitive_key}"

    p_code, p_payload = fetch_json("/api/c-server/plugins")
    assert_eq(p_code, 200, "GET /api/c-server/plugins returns 200")
    plugins = {p["name"]: p for p in p_payload.get("plugins", [])}
    assert "she_security" in plugins and plugins["she_security"]["tier"] == "core", "she_security present as core"
    assert "mod_ssl" in plugins and plugins["mod_ssl"]["tier"] == "core", "mod_ssl present as core"

    f_code, f_payload = fetch_json("/api/c-server/files")
    assert_eq(f_code, 200, "GET /api/c-server/files returns 200")
    file_paths = {f["path"] for f in f_payload.get("files", [])}
    assert "src/modules/mod_ssl.c" in file_paths, "dynamic file scan includes mod_ssl.c"

    cfg_code, _ = fetch_json("/api/c-server/config")
    assert_eq(cfg_code, 401, "GET /api/c-server/config requires Studio auth")
    logs_code, _ = fetch_json("/api/c-server/logs/access")
    assert_eq(logs_code, 401, "GET /api/c-server/logs/access requires Studio auth")

    req_obj = urllib.request.Request(
        f"{base_url}/api/c-server/request",
        data=json.dumps({"method": "GET", "path": "/server-status?json", "useServerAuth": True}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req_obj, timeout=3) as r:
            req_code = r.status
    except urllib.error.HTTPError as e:
        req_code = e.code
    assert_eq(req_code, 401, "POST /api/c-server/request requires Studio auth")
    print("  [PASS] Studio Express control-plane status sanitization, plugin registry & auth gates")


def test_ipv6_dual_stack(tmp_dir: str) -> None:
    if not socket.has_ipv6:
        print("  [SKIP] IPv6 socket support disabled in Python build")
        return
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
            s.bind(("::1", 0))
            http6_port = s.getsockname()[1]
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
            s.bind(("::1", 0))
            tls6_port = s.getsockname()[1]
    except OSError:
        print("  [SKIP] IPv6 loopback (::1) unavailable in container kernel")
        return

    cert_path, key_path = generate_self_signed_cert(tmp_dir)
    conf = write_test_conf(
        tmp_dir,
        http6_port,
        [
            "ssl.enable = 1",
            f"ssl.tls-port = {tls6_port}",
            f'ssl.cert = "{cert_path}"',
            f'ssl.key = "{key_path}"',
        ],
        bind_ip="::1",
    )

    env = os.environ.copy()
    env["SHE_AUTH_USER"] = TEST_USER
    env["SHE_AUTH_PASS"] = TEST_PASS
    proc = subprocess.Popen(
        [SHE_BIN, "-c", conf, "-p", str(http6_port), "-S", str(tls6_port)],
        cwd=C_SERVER_DIR,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    auth_hdr = basic_auth_header(TEST_USER, TEST_PASS)
    try:
        deadline = time.time() + 5.0
        while time.time() < deadline:
            try:
                with socket.create_connection(("::1", http6_port), timeout=0.3):
                    break
            except OSError:
                time.sleep(0.05)

        with socket.create_connection(("::1", http6_port), timeout=5) as sock6:
            sock6.sendall(f"GET /index.html HTTP/1.1\r\nHost: [::1]:{http6_port}\r\nConnection: close\r\n\r\n".encode("ascii"))
            code6, _, _ = read_http_response(sock6)
            assert_eq(code6, 200, "IPv6 HTTP ::1 GET /index.html returns 200")

        ctx = ssl.create_default_context(cafile=cert_path)
        ctx.check_hostname = False
        ctx.set_alpn_protocols(["http/1.1"])
        with socket.create_connection(("::1", tls6_port), timeout=5) as raw6:
            with ctx.wrap_socket(raw6, server_hostname="localhost") as ssock6:
                ssock6.sendall(
                    f"GET /ssl-status?json=1 HTTP/1.1\r\nHost: [::1]:{tls6_port}\r\nAuthorization: {auth_hdr}\r\nConnection: close\r\n\r\n".encode(
                        "ascii"
                    )
                )
                c_tls6, _, body6 = read_http_response(ssock6)
                assert_eq(c_tls6, 200, "IPv6 native OpenSSL HTTPS ::1 /ssl-status?json=1 returns 200")
                j6 = json.loads(body6.decode("utf-8"))
                assert_eq(j6["connection_encrypted"], True, "IPv6 HTTPS reports connection_encrypted True")
    finally:
        stop_proc(proc)
    print("  [PASS] IPv6 (::1) HTTP & native OpenSSL TLS dual-stack serving")


def find_child_pids(parent_pid: int) -> list[int]:
    children: list[int] = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        try:
            with open(f"/proc/{pid}/stat", "r", encoding="ascii", errors="replace") as sf:
                raw = sf.read()
            rparen = raw.rfind(")")
            if rparen != -1:
                fields = raw[rparen + 2 :].split()
                if len(fields) >= 2 and int(fields[1]) == parent_pid:
                    children.append(pid)
        except OSError:
            continue
    return sorted(children)


def test_multi_worker_reuseport(tmp_dir: str) -> None:
    mw_port = pick_free_port()
    conf = write_test_conf(tmp_dir, mw_port, [])
    access_log = os.path.join(C_SERVER_DIR, "logs", "access.log")
    before_size = os.path.getsize(access_log) if os.path.exists(access_log) else 0

    env = os.environ.copy()
    env["SHE_AUTH_USER"] = TEST_USER
    env["SHE_AUTH_PASS"] = TEST_PASS
    auth_hdr = basic_auth_header(TEST_USER, TEST_PASS)
    proc = subprocess.Popen(
        [SHE_BIN, "-c", conf, "-p", str(mw_port), "-w", "3"],
        cwd=C_SERVER_DIR,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        wait_port_ready(mw_port)
        time.sleep(0.15)

        def hit(idx: int) -> int:
            code, _, _ = raw_http_request(
                mw_port,
                f"GET /index.html?mw_probe={idx} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".encode("ascii"),
            )
            return code

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            codes = list(pool.map(hit, range(15)))
        assert all(c == 200 for c in codes), f"expected all 200 across SO_REUSEPORT workers, got {codes}"

        # Verify mmap shared-memory cluster telemetry aggregates across all 3 workers
        c_met, _, met_body = raw_http_request(
            mw_port,
            f"GET /metrics-json HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {auth_hdr}\r\nConnection: close\r\n\r\n".encode("ascii"),
        )
        assert_eq(c_met, 200, "multi-worker /metrics-json returns 200")
        met = json.loads(met_body.decode("utf-8"))
        assert_eq(met["shared_memory_cluster"], True, "shared_memory_cluster enabled for multi-worker pool")
        assert_eq(met["workers_active"], 3, "workers_active reports 3")
        assert met["requests_total"] >= 16, f"expected >= 16 cluster requests_total, got {met['requests_total']}"

        # Kill one child worker abruptly with SIGKILL and verify supervisor auto-respawns it
        children_before = find_child_pids(proc.pid)
        assert len(children_before) == 3, f"expected 3 worker children before kill, got {children_before}"
        victim = children_before[0]
        os.kill(victim, signal.SIGKILL)

        deadline = time.time() + 3.0
        children_after: list[int] = []
        while time.time() < deadline:
            children_after = find_child_pids(proc.pid)
            if len(children_after) == 3 and victim not in children_after:
                break
            time.sleep(0.05)
        assert proc.poll() is None, "master supervisor stayed alive after child SIGKILL"
        assert len(children_after) == 3 and victim not in children_after, (
            f"expected respawned 3 workers replacing pid {victim}, got {children_after}"
        )

        # SIGHUP forwarded by master -> all workers (including respawned one) stay healthy
        proc.send_signal(signal.SIGHUP)
        time.sleep(0.15)
        assert_eq(hit(99), 200, "multi-worker request succeeds after respawn + SIGHUP")

        c_met2, _, met_body2 = raw_http_request(
            mw_port,
            f"GET /metrics-json HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {auth_hdr}\r\nConnection: close\r\n\r\n".encode("ascii"),
        )
        assert_eq(c_met2, 200, "post-respawn /metrics-json returns 200")
        met2 = json.loads(met_body2.decode("utf-8"))
        assert met2["worker_restarts_total"] >= 1, f"expected worker_restarts_total >= 1, got {met2}"

        # Verify atomic O_APPEND CLF access log lines (no interleaved lines across workers)
        if os.path.exists(access_log):
            with open(access_log, "r", encoding="utf-8", errors="replace") as lf:
                lf.seek(before_size)
                new_lines = [ln for ln in lf.read().splitlines() if "mw_probe=" in ln]
            assert len(new_lines) >= 15, f"expected >=15 mw_probe access log lines, got {len(new_lines)}"
            for ln in new_lines:
                assert ln.startswith("127.0.0.1 - - ["), f"corrupted CLF line: {ln!r}"
                assert '"GET /index.html?mw_probe=' in ln, f"interleaved CLF line: {ln!r}"

        proc.terminate()
        stdout_txt, stderr_txt = proc.communicate(timeout=4)
        assert_eq(proc.returncode, 0, f"multi-worker master exited cleanly (stderr={stderr_txt!r})")
        assert "launched 3 SO_REUSEPORT workers" in stdout_txt, "master launched 3 SO_REUSEPORT workers"
        assert "[SUPERVISOR] Worker #" in stdout_txt and "respawning replacement" in stdout_txt, "supervisor respawn logged"
        assert stdout_txt.count("SO_REUSEPORT listener ready.") == 4, "3 initial + 1 respawned workers initialized listeners"
        assert stdout_txt.count("Drained cleanly") == 3, "all 3 surviving workers drained cleanly on SIGTERM"
    finally:
        stop_proc(proc)
    print("  [PASS] Multi-worker SO_REUSEPORT pool, mmap shared metrics, SIGKILL auto-respawn & atomic CLF logs")


def test_reverse_proxy_forwarding(tmp_dir: str) -> None:
    captured_requests: list[dict] = []

    class UpstreamHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args) -> None:
            return

        def do_GET(self) -> None:
            if self.path.startswith("/slow"):
                time.sleep(2.5)
                body = b'{"slow":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                try:
                    self.wfile.write(body)
                except OSError:
                    pass
                return

            captured_requests.append(
                {
                    "method": "GET",
                    "path": self.path,
                    "xff": self.headers.get("X-Forwarded-For", ""),
                    "xfh": self.headers.get("X-Forwarded-Host", ""),
                    "xfp": self.headers.get("X-Forwarded-Proto", ""),
                    "auth": self.headers.get("Authorization", ""),
                }
            )
            body = json.dumps({"proxied": True, "upstreamPath": self.path}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            cl = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(cl)
            captured_requests.append(
                {
                    "method": "POST",
                    "path": self.path,
                    "body": raw_body.decode("utf-8", errors="replace"),
                }
            )
            resp = json.dumps({"echo": raw_body.decode("utf-8", errors="replace"), "path": self.path}).encode("utf-8")
            self.send_response(201)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

    upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 0), UpstreamHandler)
    upstream_port = upstream.server_address[1]
    t = threading.Thread(target=upstream.serve_forever, daemon=True)
    t.start()

    proxy_http_port = pick_free_port()
    dead_port = pick_free_port()
    conf = write_test_conf(
        tmp_dir,
        proxy_http_port,
        [
            "proxy.enable = 1",
            'proxy.path = "/proxy"',
            f'proxy.backend = "127.0.0.1:{upstream_port}"',
        ],
    )
    proc = start_she(
        conf,
        proxy_http_port,
        env_overrides={"SHE_AUTH_USER": TEST_USER, "SHE_AUTH_PASS": TEST_PASS},
    )
    auth_hdr = basic_auth_header(TEST_USER, TEST_PASS)

    try:
        # 1. Anonymous /proxy/* and /proxy-status fail closed with 401
        c_anon, _, _ = raw_http_request(
            proxy_http_port,
            b"GET /proxy/hello?a=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        assert_eq(c_anon, 401, "anonymous /proxy/hello rejected with 401")

        # 2. Real GET forwarding + X-Forwarded-* headers + Authorization NOT leaked to upstream
        c_get, hdrs_get, body_get = raw_http_request(
            proxy_http_port,
            f"GET /proxy/items?page=2 HTTP/1.1\r\nHost: 127.0.0.1:{proxy_http_port}\r\nAuthorization: {auth_hdr}\r\nConnection: close\r\n\r\n".encode(
                "ascii"
            ),
        )
        assert_eq(c_get, 200, "GET /proxy/items?page=2 forwarded and returned 200")
        assert hdrs_get.get("x-proxy-backend") == f"127.0.0.1:{upstream_port}", "X-Proxy-Backend header set"
        j_get = json.loads(body_get.decode("utf-8"))
        assert_eq(j_get["upstreamPath"], "/items?page=2", "proxy stripped /proxy prefix and kept query")
        assert_eq(captured_requests[-1]["xff"], "127.0.0.1", "X-Forwarded-For propagated")
        assert_eq(captured_requests[-1]["xfp"], "http", "X-Forwarded-Proto propagated")
        assert_eq(captured_requests[-1]["auth"], "", "SHE Basic Auth header stripped before upstream")

        # 3. Real POST forwarding with multi-packet body + Keep-Alive second request on same socket
        post_payload = b'{"hello":"she_proxy_body"}'
        with socket.create_connection(("127.0.0.1", proxy_http_port), timeout=5) as ka_sock:
            ka_sock.sendall(
                f"POST /proxy/submit HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {auth_hdr}\r\nContent-Type: application/json\r\nContent-Length: {len(post_payload)}\r\n\r\n".encode(
                    "ascii"
                )
            )
            time.sleep(0.05)
            ka_sock.sendall(post_payload)
            c_post, _, body_post = read_http_response(ka_sock)
            assert_eq(c_post, 201, "POST /proxy/submit forwarded upstream 201 status")
            j_post = json.loads(body_post.decode("utf-8"))
            assert_eq(j_post["echo"], post_payload.decode("utf-8"), "POST body forwarded byte-for-byte")

            # Reuse same Keep-Alive socket to query /proxy-status?json=1
            ka_sock.sendall(
                f"GET /proxy-status?json=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {auth_hdr}\r\nConnection: close\r\n\r\n".encode(
                    "ascii"
                )
            )
            c_st, _, body_st = read_http_response(ka_sock)
            assert_eq(c_st, 200, "Keep-Alive /proxy-status?json=1 returns 200")
            j_st = json.loads(body_st.decode("utf-8"))
            assert_eq(j_st["mode"], "nonblocking-epoll-reverse-proxy", "proxy-status reports real mode")
            assert j_st["total_proxied_requests"] >= 2, "proxy-status tracked proxied requests"

        # 4. Slow upstream (> read-timeout=2s) returns 504 Gateway Timeout
        c_504, _, _ = raw_http_request(
            proxy_http_port,
            f"GET /proxy/slow HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {auth_hdr}\r\nConnection: close\r\n\r\n".encode(
                "ascii"
            ),
            timeout=6.0,
        )
        assert_eq(c_504, 504, "stalled upstream triggers 504 Gateway Timeout")

        # 5. Unreachable backend returns 502 Bad Gateway
        bad_port = pick_free_port()
        bad_conf = write_test_conf(
            tmp_dir,
            bad_port,
            [
                "proxy.enable = 1",
                'proxy.path = "/proxy"',
                f'proxy.backend = "127.0.0.1:{dead_port}"',
            ],
        )
        bad_proc = start_she(
            bad_conf,
            bad_port,
            env_overrides={"SHE_AUTH_USER": TEST_USER, "SHE_AUTH_PASS": TEST_PASS},
        )
        try:
            c_502, _, _ = raw_http_request(
                bad_port,
                f"GET /proxy/ping HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {auth_hdr}\r\nConnection: close\r\n\r\n".encode(
                    "ascii"
                ),
            )
            assert_eq(c_502, 502, "unreachable backend returns 502 Bad Gateway")
        finally:
            stop_proc(bad_proc)
    finally:
        stop_proc(proc)
        upstream.shutdown()
        upstream.server_close()

    print("  [PASS] Real non-blocking reverse proxy (GET/POST body, Keep-Alive, 502 Bad Gateway, 504 Timeout)")


def ws_encode_client_frame(opcode: int, payload: bytes, mask_key: bytes = b"\x37\xfa\x21\x3d", fin: int = 1) -> bytes:
    b0 = ((fin & 1) << 7) | (opcode & 0x0F)
    plen = len(payload)
    if plen <= 125:
        hdr = bytes([b0, 0x80 | plen])
    elif plen <= 65535:
        hdr = bytes([b0, 0x80 | 126]) + struct.pack("!H", plen)
    else:
        hdr = bytes([b0, 0x80 | 127]) + struct.pack("!Q", plen)
    masked = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
    return hdr + mask_key + masked


def ws_recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise AssertionError(f"Unexpected EOF reading {n} WS bytes (got {len(buf)})")
        buf.extend(chunk)
    return bytes(buf)


def ws_read_server_frame(sock: socket.socket) -> tuple[int, int, bytes]:
    hdr = ws_recv_exact(sock, 2)
    fin = (hdr[0] >> 7) & 1
    opcode = hdr[0] & 0x0F
    masked = (hdr[1] >> 7) & 1
    assert_eq(masked, 0, "RFC 6455 server->client frame must be unmasked")
    plen = hdr[1] & 0x7F
    if plen == 126:
        plen = struct.unpack("!H", ws_recv_exact(sock, 2))[0]
    elif plen == 127:
        plen = struct.unpack("!Q", ws_recv_exact(sock, 8))[0]
    payload = ws_recv_exact(sock, plen) if plen > 0 else b""
    return fin, opcode, payload


def test_websocket_duplex(tmp_dir: str) -> None:
    ws_http_port = pick_free_port()
    ws_tls_port = pick_free_port()
    cert_path, key_path = generate_self_signed_cert(tmp_dir)
    conf = write_test_conf(
        tmp_dir,
        ws_http_port,
        [
            "ssl.enable = 1",
            f"ssl.tls-port = {ws_tls_port}",
            f'ssl.cert = "{cert_path}"',
            f'ssl.key = "{key_path}"',
        ],
    )
    proc = start_she(
        conf,
        ws_http_port,
        tls_port=ws_tls_port,
        env_overrides={"SHE_AUTH_USER": TEST_USER, "SHE_AUTH_PASS": TEST_PASS},
    )
    auth_hdr = basic_auth_header(TEST_USER, TEST_PASS)

    def run_duplex_exchange(sock: socket.socket, host_hdr: str, test_slowloris_immunity: bool) -> None:
        ws_key = "dGhlIHNhbXBsZSBub25jZQ=="
        expected_accept = base64.b64encode(
            hashlib.sha1(f"{ws_key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11".encode("ascii")).digest()
        ).decode("ascii")
        handshake = (
            f"GET /ws HTTP/1.1\r\n"
            f"Host: {host_hdr}\r\n"
            f"Authorization: {auth_hdr}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
        sock.sendall(handshake)
        code, hdrs, _ = read_http_response(sock)
        assert_eq(code, 101, "WebSocket handshake returns 101 Switching Protocols")
        assert_eq(hdrs.get("upgrade", "").lower(), "websocket", "Upgrade: websocket header present")
        assert_eq(hdrs.get("sec-websocket-accept", ""), expected_accept, "Sec-WebSocket-Accept matches RFC 6455 SHA-1")

        # 1. Text frame echo (0x1)
        sock.sendall(ws_encode_client_frame(0x1, b"hello-she-ws"))
        fin, op, payload = ws_read_server_frame(sock)
        assert_eq((fin, op, payload), (1, 0x1, b"hello-she-ws"), "Text frame echoed verbatim")

        # 2. Extended-126 binary frame echo (0x2, 300 bytes)
        bin_data = bytes((i * 7) & 0xFF for i in range(300))
        sock.sendall(ws_encode_client_frame(0x2, bin_data, mask_key=b"\x91\x42\x0f\xc8"))
        fin, op, payload = ws_read_server_frame(sock)
        assert_eq((fin, op, payload), (1, 0x2, bin_data), "300-byte Binary frame (126-bit length) echoed verbatim")

        # 3. Ping (0x9) -> Pong (0xA)
        sock.sendall(ws_encode_client_frame(0x9, b"hb-1"))
        fin, op, payload = ws_read_server_frame(sock)
        assert_eq((fin, op, payload), (1, 0xA, b"hb-1"), "Ping frame answered with Pong + matching payload")

        # 4. Verify immunity against HTTP Slowloris read-timeout (2s) on upgraded WS stream
        if test_slowloris_immunity:
            time.sleep(2.2)
            sock.sendall(ws_encode_client_frame(0x1, b"survived-read-timeout"))
            fin, op, payload = ws_read_server_frame(sock)
            assert_eq((fin, op, payload), (1, 0x1, b"survived-read-timeout"), "WS stays alive past HTTP read-timeout")

        # 5. Close (0x8, status 1000) -> Server Close ack + clean EOF
        sock.sendall(ws_encode_client_frame(0x8, struct.pack("!H", 1000)))
        fin, op, payload = ws_read_server_frame(sock)
        assert_eq((fin, op, payload), (1, 0x8, struct.pack("!H", 1000)), "Close 1000 echoed back")
        eof = sock.recv(64)
        assert_eq(eof, b"", "WebSocket socket closed cleanly after Close handshake")

    try:
        # Anonymous WebSocket upgrade must fail closed with 401
        c_anon, _, _ = raw_http_request(
            ws_http_port,
            b"GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nConnection: close\r\n\r\n",
        )
        assert_eq(c_anon, 401, "anonymous WebSocket upgrade rejected with 401")

        # Plaintext ws:// full-duplex exchange + Slowloris timeout immunity check
        with socket.create_connection(("127.0.0.1", ws_http_port), timeout=6) as ws_sock:
            run_duplex_exchange(ws_sock, f"127.0.0.1:{ws_http_port}", test_slowloris_immunity=True)

        # Native OpenSSL wss:// full-duplex exchange
        ctx = ssl.create_default_context(cafile=cert_path)
        ctx.set_alpn_protocols(["http/1.1"])
        with socket.create_connection(("127.0.0.1", ws_tls_port), timeout=6) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname="127.0.0.1") as wss_sock:
                run_duplex_exchange(wss_sock, f"127.0.0.1:{ws_tls_port}", test_slowloris_immunity=False)

        # Verify /ws?json=1 reports full-duplex stats accurately
        c_st, _, st_body = raw_http_request(
            ws_http_port,
            f"GET /ws?json=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {auth_hdr}\r\nConnection: close\r\n\r\n".encode("ascii"),
        )
        assert_eq(c_st, 200, "GET /ws?json=1 returns 200")
        ws_st = json.loads(st_body.decode("utf-8"))
        assert_eq(ws_st["mode"], "full-duplex-rfc6455", "ws-status reports full-duplex-rfc6455")
        assert_eq(ws_st["active_sessions"], 0, "all WebSocket sessions cleaned up")
        assert ws_st["handshakes_total"] >= 2, f"expected >=2 handshakes, got {ws_st}"
        assert ws_st["frames_rx"] >= 9 and ws_st["frames_tx"] >= 9, f"expected >=9 RX/TX frames, got {ws_st}"
    finally:
        stop_proc(proc)
    print("  [PASS] Full-duplex RFC 6455 WebSocket over ws:// & wss:// (Text, Binary-126, Ping/Pong, Close, timeout immunity)")


def fcgi_pack_record(rec_type: int, req_id: int, payload: bytes) -> bytes:
    pad_len = (8 - (len(payload) & 7)) & 7
    hdr = struct.pack("!BBHHBB", 1, rec_type, req_id, len(payload), pad_len, 0)
    return hdr + payload + (b"\x00" * pad_len)


def fcgi_decode_params(raw: bytes) -> dict[str, str]:
    params: dict[str, str] = {}
    i = 0
    while i < len(raw):
        if raw[i] & 0x80:
            nlen = struct.unpack("!I", raw[i : i + 4])[0] & 0x7FFFFFFF
            i += 4
        else:
            nlen = raw[i]
            i += 1
        if raw[i] & 0x80:
            vlen = struct.unpack("!I", raw[i : i + 4])[0] & 0x7FFFFFFF
            i += 4
        else:
            vlen = raw[i]
            i += 1
        name = raw[i : i + nlen].decode("latin1")
        i += nlen
        val = raw[i : i + vlen].decode("latin1")
        i += vlen
        params[name] = val
    return params


def test_fastcgi_upstream_gateway(tmp_dir: str) -> None:
    import socketserver

    captured_fcgi: list[dict] = []

    class FcgiHandler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            buf = bytearray()
            params_raw = bytearray()
            stdin_raw = bytearray()
            req_id = 1
            seen_stdin_end = False

            while not seen_stdin_end:
                while len(buf) < 8:
                    chunk = self.request.recv(4096)
                    if not chunk:
                        return
                    buf.extend(chunk)
                ver, rtype, rid, clen, plen, _ = struct.unpack("!BBHHBB", buf[:8])
                if ver != 1:
                    return
                total = 8 + clen + plen
                while len(buf) < total:
                    chunk = self.request.recv(4096)
                    if not chunk:
                        return
                    buf.extend(chunk)
                payload = bytes(buf[8 : 8 + clen])
                del buf[:total]
                req_id = rid

                if rtype == 4:  # FCGI_PARAMS
                    params_raw.extend(payload)
                elif rtype == 5:  # FCGI_STDIN
                    if clen == 0:
                        seen_stdin_end = True
                    else:
                        stdin_raw.extend(payload)

            params = fcgi_decode_params(bytes(params_raw))
            path_info = params.get("PATH_INFO", "")
            if path_info.startswith("/slow"):
                time.sleep(2.5)

            captured_fcgi.append({"params": params, "stdin": bytes(stdin_raw)})

            method = params.get("REQUEST_METHOD", "GET")
            if method == "POST":
                body_json = json.dumps(
                    {
                        "fcgi": True,
                        "method": method,
                        "pathInfo": path_info,
                        "echo": bytes(stdin_raw).decode("utf-8", errors="replace"),
                    }
                ).encode("utf-8")
                cgi = (
                    b"Status: 201 Created\r\n"
                    b"Content-Type: application/json\r\n"
                    b"X-Upstream-Engine: python-fcgi-responder\r\n\r\n"
                    + body_json
                )
            else:
                body_json = json.dumps(
                    {
                        "fcgi": True,
                        "method": method,
                        "scriptName": params.get("SCRIPT_NAME", ""),
                        "pathInfo": path_info,
                        "query": params.get("QUERY_STRING", ""),
                        "customHdr": params.get("HTTP_X_FCGI_TEST", ""),
                        "leakedAuth": params.get("HTTP_AUTHORIZATION", ""),
                    }
                ).encode("utf-8")
                cgi = (
                    b"Status: 200 OK\r\n"
                    b"Content-Type: application/json\r\n"
                    b"X-Upstream-Engine: python-fcgi-responder\r\n\r\n"
                    + body_json
                )

            end_body = struct.pack("!IB3x", 0, 0)
            resp_wire = (
                fcgi_pack_record(6, req_id, cgi)
                + fcgi_pack_record(6, req_id, b"")
                + fcgi_pack_record(3, req_id, end_body)
            )
            try:
                self.request.sendall(resp_wire)
            except OSError:
                pass

    class ThreadingTCP(socketserver.ThreadingMixIn, socketserver.TCPServer):
        allow_reuse_address = True
        daemon_threads = True

    fcgi_srv = ThreadingTCP(("127.0.0.1", 0), FcgiHandler)
    fcgi_port = fcgi_srv.server_address[1]
    t = threading.Thread(target=fcgi_srv.serve_forever, daemon=True)
    t.start()

    http_port = pick_free_port()
    dead_port = pick_free_port()
    conf = write_test_conf(
        tmp_dir,
        http_port,
        [
            "fastcgi.enable = 1",
            'fastcgi.path = "/fastcgi"',
            f'fastcgi.backend = "127.0.0.1:{fcgi_port}"',
        ],
    )
    proc = start_she(conf, http_port, env_overrides={"SHE_AUTH_USER": TEST_USER, "SHE_AUTH_PASS": TEST_PASS})
    auth_hdr = basic_auth_header(TEST_USER, TEST_PASS)

    try:
        # 1. Anonymous FastCGI request must fail closed with 401
        c_anon, _, _ = raw_http_request(
            http_port,
            b"GET /fastcgi/hello?x=42 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        assert_eq(c_anon, 401, "anonymous /fastcgi/hello rejected with 401")

        # 2. Authenticated GET over FastCGI 1.0 TCP upstream + CGI headers + Authorization stripped
        c_get, hdrs_get, body_get = raw_http_request(
            http_port,
            f"GET /fastcgi/hello?x=42 HTTP/1.1\r\nHost: 127.0.0.1:{http_port}\r\nAuthorization: {auth_hdr}\r\nX-Fcgi-Test: she-e2e\r\nConnection: close\r\n\r\n".encode(
                "ascii"
            ),
        )
        assert_eq(c_get, 200, "GET /fastcgi/hello?x=42 returns 200 from TCP FastCGI responder")
        assert_eq(hdrs_get.get("x-upstream-engine", ""), "python-fcgi-responder", "CGI X-Upstream-Engine preserved")
        assert_eq(hdrs_get.get("x-fastcgi-gateway", ""), "SHE-FCGI/1.0", "X-FastCGI-Gateway header set")
        j_get = json.loads(body_get.decode("utf-8"))
        assert_eq(j_get["pathInfo"], "/hello", "FastCGI PATH_INFO stripped /fastcgi prefix")
        assert_eq(j_get["query"], "x=42", "FastCGI QUERY_STRING passed")
        assert_eq(j_get["customHdr"], "she-e2e", "FastCGI HTTP_X_FCGI_TEST propagated")
        assert_eq(j_get["leakedAuth"], "", "SHE Basic Auth header stripped before FastCGI")

        # 3. Authenticated POST body via FCGI_STDIN + Keep-Alive /fastcgi-status?json=1
        post_body = b'{"fcgi_payload":"stdin_ok"}'
        with socket.create_connection(("127.0.0.1", http_port), timeout=5) as sock:
            sock.sendall(
                f"POST /fastcgi/submit HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {auth_hdr}\r\nContent-Type: application/json\r\nContent-Length: {len(post_body)}\r\n\r\n".encode(
                    "ascii"
                )
            )
            time.sleep(0.05)
            sock.sendall(post_body)
            c_post, _, b_post = read_http_response(sock)
            assert_eq(c_post, 201, "POST /fastcgi/submit returns upstream CGI Status: 201")
            j_post = json.loads(b_post.decode("utf-8"))
            assert_eq(j_post["echo"], post_body.decode("utf-8"), "FCGI_STDIN forwarded full POST body")

            sock.sendall(
                f"GET /fastcgi-status?json=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {auth_hdr}\r\nConnection: close\r\n\r\n".encode(
                    "ascii"
                )
            )
            c_st, _, b_st = read_http_response(sock)
            assert_eq(c_st, 200, "Keep-Alive /fastcgi-status?json=1 returns 200")
            j_st = json.loads(b_st.decode("utf-8"))
            assert_eq(j_st["mode"], "nonblocking-epoll-fastcgi-tcp", "fastcgi-status reports real mode")
            assert j_st["total_requests"] >= 2, f"expected >=2 FastCGI requests, got {j_st}"

        # 4. Stalled FastCGI responder returns 504 Gateway Timeout
        c_504, _, _ = raw_http_request(
            http_port,
            f"GET /fastcgi/slow HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {auth_hdr}\r\nConnection: close\r\n\r\n".encode(
                "ascii"
            ),
            timeout=6.0,
        )
        assert_eq(c_504, 504, "stalled FastCGI upstream triggers 504 Gateway Timeout")

        # 5. Unreachable FastCGI port returns 502 Bad Gateway
        bad_port = pick_free_port()
        bad_conf = write_test_conf(
            tmp_dir,
            bad_port,
            [
                "fastcgi.enable = 1",
                'fastcgi.path = "/fastcgi"',
                f'fastcgi.backend = "127.0.0.1:{dead_port}"',
            ],
        )
        bad_proc = start_she(bad_conf, bad_port, env_overrides={"SHE_AUTH_USER": TEST_USER, "SHE_AUTH_PASS": TEST_PASS})
        try:
            c_502, _, _ = raw_http_request(
                bad_port,
                f"GET /fastcgi/hello HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {auth_hdr}\r\nConnection: close\r\n\r\n".encode(
                    "ascii"
                ),
            )
            assert_eq(c_502, 502, "unreachable FastCGI backend returns 502 Bad Gateway")
        finally:
            stop_proc(bad_proc)
    finally:
        stop_proc(proc)
        fcgi_srv.shutdown()
        fcgi_srv.server_close()

    print("  [PASS] Real non-blocking FastCGI 1.0 TCP upstream (GET/POST STDIN, CGI status, Keep-Alive, 502/504)")


def h2_pack_frame(ftype: int, flags: int, stream_id: int, payload: bytes = b"") -> bytes:
    plen = len(payload)
    hdr = bytes([(plen >> 16) & 0xFF, (plen >> 8) & 0xFF, plen & 0xFF, ftype, flags]) + struct.pack(
        "!I", stream_id & 0x7FFFFFFF
    )
    return hdr + payload


def h2_read_frame(sock: socket.socket) -> tuple[int, int, int, bytes]:
    hdr = ws_recv_exact(sock, 9)
    plen = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2]
    ftype = hdr[3]
    fflags = hdr[4]
    sid = struct.unpack("!I", hdr[5:9])[0] & 0x7FFFFFFF
    payload = ws_recv_exact(sock, plen) if plen > 0 else b""
    return ftype, fflags, sid, payload


def hpack_encode_lit_str(s: bytes) -> bytes:
    # 7-bit integer without Huffman (prefix 0x00)
    n = len(s)
    if n < 127:
        return bytes([n]) + s
    out = bytearray([0x7F])
    n -= 127
    while n >= 128:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out) + s


def hpack_encode_get_headers(path: str, authority: str, scheme: str = "http", auth: str | None = None) -> bytes:
    out = bytearray()
    out.append(0x82)  # :method GET
    out.append(0x87 if scheme == "https" else 0x86)  # :scheme https/http
    out.append(0x04)  # :path literal without indexing
    out.extend(hpack_encode_lit_str(path.encode("ascii")))
    out.append(0x01)  # :authority literal without indexing
    out.extend(hpack_encode_lit_str(authority.encode("ascii")))
    if auth:
        out.extend(b"\x0f\x08")  # authorization literal without indexing (4-bit prefix index 23 = 15 + 8)
        out.extend(hpack_encode_lit_str(auth.encode("ascii")))
    return bytes(out)


def hpack_extract_status(block: bytes) -> str:
    if not block:
        return ""
    b0 = block[0]
    static_status = {0x88: "200", 0x89: "204", 0x8A: "206", 0x8B: "304", 0x8C: "400", 0x8D: "404", 0x8E: "500"}
    if b0 in static_status:
        return static_status[b0]
    if b0 == 0x08 and len(block) >= 2:
        slen = block[1] & 0x7F
        return block[2 : 2 + slen].decode("ascii", errors="replace")
    return ""


def h2_collect_stream_response(sock: socket.socket, stream_id: int) -> tuple[str, bytes]:
    status = ""
    body = bytearray()
    while True:
        ftype, fflags, sid, payload = h2_read_frame(sock)
        if ftype in (0x04, 0x06, 0x08) and sid == 0:
            # Skip server connection-level SETTINGS / PING / WINDOW_UPDATE
            continue
        if sid != stream_id:
            continue
        if ftype == 0x01:  # HEADERS
            status = hpack_extract_status(payload)
            if fflags & 0x01:  # END_STREAM
                break
        elif ftype == 0x00:  # DATA
            body.extend(payload)
            if fflags & 0x01:
                break
    return status, bytes(body)


def test_http2_h2c_and_alpn_tls(tmp_dir: str) -> None:
    h2_http_port = pick_free_port()
    h2_tls_port = pick_free_port()
    cert_path, key_path = generate_self_signed_cert(tmp_dir)
    conf = write_test_conf(
        tmp_dir,
        h2_http_port,
        [
            "http2.enable = 1",
            "ssl.enable = 1",
            f"ssl.tls-port = {h2_tls_port}",
            f'ssl.cert = "{cert_path}"',
            f'ssl.key = "{key_path}"',
        ],
    )
    proc = start_she(
        conf,
        h2_http_port,
        tls_port=h2_tls_port,
        env_overrides={"SHE_AUTH_USER": TEST_USER, "SHE_AUTH_PASS": TEST_PASS},
    )
    auth_hdr = basic_auth_header(TEST_USER, TEST_PASS)

    try:
        # 1. Plaintext h2c Prior-Knowledge session
        with socket.create_connection(("127.0.0.1", h2_http_port), timeout=5) as h2_sock:
            h2_sock.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            h2_sock.sendall(h2_pack_frame(0x04, 0x00, 0, b""))  # empty SETTINGS
            h2_sock.sendall(h2_pack_frame(0x06, 0x00, 0, b"H2PING01"))  # PING

            saw_srv_settings = False
            saw_settings_ack = False
            saw_ping_ack = False
            while not (saw_srv_settings and saw_settings_ack and saw_ping_ack):
                ft, ff, sid, pay = h2_read_frame(h2_sock)
                if ft == 0x04 and sid == 0 and (ff & 0x01) == 0:
                    saw_srv_settings = True
                    h2_sock.sendall(h2_pack_frame(0x04, 0x01, 0, b""))  # ACK server SETTINGS
                elif ft == 0x04 and sid == 0 and (ff & 0x01) == 1:
                    saw_settings_ack = True
                elif ft == 0x06 and sid == 0 and (ff & 0x01) == 1:
                    assert_eq(pay, b"H2PING01", "h2c PING ACK echoes 8-byte opaque payload")
                    saw_ping_ack = True

            # Stream 1: GET /index.html
            h2_sock.sendall(
                h2_pack_frame(0x01, 0x05, 1, hpack_encode_get_headers("/index.html", f"127.0.0.1:{h2_http_port}"))
            )
            st1, b1 = h2_collect_stream_response(h2_sock, 1)
            assert_eq(st1, "200", "h2c GET /index.html returns :status 200")
            with open(os.path.join(C_SERVER_DIR, "www", "index.html"), "rb") as f:
                assert_eq(b1, f.read(), "h2c GET /index.html body matches disk verbatim")

            # Stream 3: GET /secure/ anonymously -> 401
            h2_sock.sendall(
                h2_pack_frame(0x01, 0x05, 3, hpack_encode_get_headers("/secure/", f"127.0.0.1:{h2_http_port}"))
            )
            st3, _ = h2_collect_stream_response(h2_sock, 3)
            assert_eq(st3, "401", "h2c anonymous GET /secure/ rejected with :status 401")

            # Stream 5: GET /secure/ with Basic Auth -> 200
            h2_sock.sendall(
                h2_pack_frame(
                    0x01, 0x05, 5, hpack_encode_get_headers("/secure/", f"127.0.0.1:{h2_http_port}", auth=auth_hdr)
                )
            )
            st5, _ = h2_collect_stream_response(h2_sock, 5)
            assert_eq(st5, "200", "h2c authenticated GET /secure/ returns :status 200")

            # Stream 7: GET /h2-status?json=1 -> 200 + live RFC 9113 telemetry
            h2_sock.sendall(
                h2_pack_frame(
                    0x01, 0x05, 7, hpack_encode_get_headers("/h2-status?json=1", f"127.0.0.1:{h2_http_port}", auth=auth_hdr)
                )
            )
            st7, b7 = h2_collect_stream_response(h2_sock, 7)
            assert_eq(st7, "200", "h2c /h2-status?json=1 returns :status 200")
            j7 = json.loads(b7.decode("utf-8"))
            assert_eq(j7["mode"], "rfc9113-h2c-and-alpn-h2", "h2-status reports real RFC 9113 mode")
            assert_eq(j7["hpack_huffman"], True, "h2-status reports HPACK Huffman active")
            assert j7["h2_streams_total"] >= 3, f"expected >=3 prior completed H2 streams, got {j7}"

            # Clean GOAWAY shutdown
            h2_sock.sendall(h2_pack_frame(0x07, 0x00, 0, struct.pack("!II", 7, 0)))
            assert_eq(h2_sock.recv(64), b"", "h2c socket closes cleanly after GOAWAY")

        # 2. Native OpenSSL TLS ALPN "h2" session
        ctx = ssl.create_default_context(cafile=cert_path)
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        with socket.create_connection(("127.0.0.1", h2_tls_port), timeout=5) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname="127.0.0.1") as h2_tls:
                assert_eq(h2_tls.selected_alpn_protocol(), "h2", "TLS ALPN negotiates HTTP/2 (h2)")
                h2_tls.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
                h2_tls.sendall(h2_pack_frame(0x04, 0x00, 0, b""))

                # Drain initial server SETTINGS + ACK
                seen_s = False
                seen_a = False
                while not (seen_s and seen_a):
                    ft, ff, sid, _ = h2_read_frame(h2_tls)
                    if ft == 0x04 and sid == 0 and (ff & 0x01) == 0:
                        seen_s = True
                        h2_tls.sendall(h2_pack_frame(0x04, 0x01, 0, b""))
                    elif ft == 0x04 and sid == 0 and (ff & 0x01) == 1:
                        seen_a = True

                h2_tls.sendall(
                    h2_pack_frame(
                        0x01,
                        0x05,
                        1,
                        hpack_encode_get_headers("/style.css", f"127.0.0.1:{h2_tls_port}", scheme="https"),
                    )
                )
                st_css, b_css = h2_collect_stream_response(h2_tls, 1)
                assert_eq(st_css, "200", "TLS ALPN h2 GET /style.css returns :status 200")
                with open(os.path.join(C_SERVER_DIR, "www", "style.css"), "rb") as f:
                    assert_eq(b_css, f.read(), "TLS ALPN h2 static file matches disk byte-for-byte")

                h2_tls.sendall(
                    h2_pack_frame(
                        0x01,
                        0x05,
                        3,
                        hpack_encode_get_headers(
                            "/metrics-json", f"127.0.0.1:{h2_tls_port}", scheme="https", auth=auth_hdr
                        ),
                    )
                )
                st_met, b_met = h2_collect_stream_response(h2_tls, 3)
                assert_eq(st_met, "200", "TLS ALPN h2 /metrics-json returns :status 200")
                j_met = json.loads(b_met.decode("utf-8"))
                assert j_met["http2_connections_total"] >= 2, f"expected >=2 H2 conns, got {j_met}"
                assert j_met["http2_streams_total"] >= 5, f"expected >=5 prior completed H2 streams, got {j_met}"
                assert "fastcgi_requests_total" in j_met, "metrics-json exposes fastcgi_requests_total"
    finally:
        stop_proc(proc)
    print("  [PASS] HTTP/2 RFC 9113 (h2c prior-knowledge & TLS ALPN h2, HPACK, Auth, static DATA & GOAWAY)")


def hpack_encode_post_headers(
    path: str,
    authority: str,
    content_length: int,
    scheme: str = "http",
    auth: str | None = None,
    content_type: str = "application/json",
) -> bytes:
    out = bytearray()
    out.append(0x83)  # :method POST
    out.append(0x87 if scheme == "https" else 0x86)  # :scheme https/http
    out.append(0x04)  # :path literal without indexing
    out.extend(hpack_encode_lit_str(path.encode("ascii")))
    out.append(0x01)  # :authority literal without indexing
    out.extend(hpack_encode_lit_str(authority.encode("ascii")))
    out.extend(b"\x0f\x10")  # content-type (static index 31 = 15 + 16)
    out.extend(hpack_encode_lit_str(content_type.encode("ascii")))
    out.extend(b"\x0f\x0d")  # content-length (static index 28 = 15 + 13)
    out.extend(hpack_encode_lit_str(str(content_length).encode("ascii")))
    if auth:
        out.extend(b"\x0f\x08")  # authorization (static index 23 = 15 + 8)
        out.extend(hpack_encode_lit_str(auth.encode("ascii")))
    return bytes(out)


def pem_sha256_fp(pem_path: str) -> str:
    with open(pem_path, "r", encoding="ascii") as f:
        lines = [ln.strip() for ln in f if not ln.strip().startswith("-----")]
    der = base64.b64decode("".join(lines))
    return hashlib.sha256(der).hexdigest()


def test_real_openssl_mtls(tmp_dir: str) -> None:
    srv_cert, srv_key = generate_self_signed_cert(tmp_dir)
    ca_cert = os.path.join(tmp_dir, "mtls_ca_cert.pem")
    ca_key = os.path.join(tmp_dir, "mtls_ca_key.pem")
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-keyout", ca_key, "-out", ca_cert, "-days", "2", "-nodes",
            "-subj", "/CN=SHE-E2E-Client-CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )

    def issue_client_cert(prefix: str, sign_ca_cert: str, sign_ca_key: str, cn: str, san_uri: str) -> tuple[str, str]:
        csr = os.path.join(tmp_dir, f"{prefix}.csr")
        key = os.path.join(tmp_dir, f"{prefix}_key.pem")
        cert = os.path.join(tmp_dir, f"{prefix}_cert.pem")
        ext = os.path.join(tmp_dir, f"{prefix}_ext.cnf")
        subprocess.run(
            [
                "openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-keyout", key, "-out", csr, "-nodes", "-subj", f"/CN={cn}",
            ],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        with open(ext, "w", encoding="ascii") as ef:
            ef.write(f"basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\nsubjectAltName=URI:{san_uri}\n")
        subprocess.run(
            [
                "openssl", "x509", "-req", "-in", csr,
                "-CA", sign_ca_cert, "-CAkey", sign_ca_key, "-CAcreateserial",
                "-out", cert, "-days", "2", "-extfile", ext,
            ],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        return cert, key

    valid_spiffe = "spiffe://she.mesh/ns/prod/sa/e2e-client"
    valid_cert, valid_key = issue_client_cert("valid_client", ca_cert, ca_key, "e2e-spiffe-client", valid_spiffe)
    valid_fp = pem_sha256_fp(valid_cert)

    wrong_cert, wrong_key = issue_client_cert(
        "wrong_spiffe", ca_cert, ca_key, "e2e-wrong-san", "https://wrong.example/id"
    )

    rogue_ca_cert = os.path.join(tmp_dir, "rogue_ca_cert.pem")
    rogue_ca_key = os.path.join(tmp_dir, "rogue_ca_key.pem")
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-keyout", rogue_ca_key, "-out", rogue_ca_cert, "-days", "2", "-nodes",
            "-subj", "/CN=SHE-Rogue-CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    rogue_cert, rogue_key = issue_client_cert("rogue_client", rogue_ca_cert, rogue_ca_key, "e2e-rogue", valid_spiffe)

    captured_proxy_hdrs: list[dict[str, str]] = []

    class MtlsUpstream(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args) -> None:
            return

        def do_GET(self) -> None:
            hdrs = {
                "verify": self.headers.get("X-SSL-Client-Verify", ""),
                "dn": self.headers.get("X-SSL-Client-DN", ""),
                "spiffe": self.headers.get("X-SSL-Client-SPIFFE", ""),
                "sha256": self.headers.get("X-SSL-Client-SHA256", ""),
            }
            captured_proxy_hdrs.append(hdrs)
            body = json.dumps(hdrs).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MtlsUpstream)
    upstream_port = upstream.server_address[1]
    t = threading.Thread(target=upstream.serve_forever, daemon=True)
    t.start()

    http_port = pick_free_port()
    tls_port = pick_free_port()
    conf = write_test_conf(
        tmp_dir,
        http_port,
        [
            "ssl.enable = 1",
            f"ssl.tls-port = {tls_port}",
            f'ssl.cert = "{srv_cert}"',
            f'ssl.key = "{srv_key}"',
            f'ssl.client-ca = "{ca_cert}"',
            "ssl.verify-client = 2",
            'ssl.require-spiffe-prefix = "spiffe://she.mesh/"',
            "auth.mtls-allow = 1",
            "proxy.enable = 1",
            'proxy.path = "/proxy"',
            f'proxy.backend = "127.0.0.1:{upstream_port}"',
        ],
    )
    proc = start_she(
        conf,
        http_port,
        tls_port=tls_port,
        env_overrides={"SHE_AUTH_USER": TEST_USER, "SHE_AUTH_PASS": TEST_PASS},
    )

    def attempt_mtls_reject(label: str, client_cert: str | None = None, client_key: str | None = None) -> None:
        ctx = ssl.create_default_context(cafile=srv_cert)
        if client_cert and client_key:
            ctx.load_cert_chain(certfile=client_cert, keyfile=client_key)
        try:
            with socket.create_connection(("127.0.0.1", tls_port), timeout=4) as raw_s:
                with ctx.wrap_socket(raw_s, server_hostname="127.0.0.1") as ss:
                    ss.sendall(b"GET /mtls-status?json=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                    code, _, _ = read_http_response(ss)
                    raise AssertionError(f"{label} unexpectedly succeeded with HTTP {code}")
        except (ssl.SSLError, OSError, AssertionError) as exc:
            if "unexpectedly succeeded" in str(exc):
                raise

    try:
        # 1. Plaintext HTTP cannot use auth.mtls-allow and remains 401
        c_plain, _, _ = raw_http_request(
            http_port,
            b"GET /mtls-status?json=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        assert_eq(c_plain, 401, "plaintext /mtls-status stays 401 even with auth.mtls-allow = 1")

        # 2. Missing cert, rogue CA cert, and wrong SPIFFE SAN must all fail TLS verification
        attempt_mtls_reject("missing client cert")
        attempt_mtls_reject("rogue CA client cert", rogue_cert, rogue_key)
        attempt_mtls_reject("non-matching SPIFFE SAN client cert", wrong_cert, wrong_key)

        # 3. Valid SPIFFE mTLS cert authenticates without Basic Auth and propagates verified headers
        ctx_ok = ssl.create_default_context(cafile=srv_cert)
        ctx_ok.load_cert_chain(certfile=valid_cert, keyfile=valid_key)
        with socket.create_connection(("127.0.0.1", tls_port), timeout=5) as raw_ok:
            with ctx_ok.wrap_socket(raw_ok, server_hostname="127.0.0.1") as ss_ok:
                ss_ok.sendall(b"GET /mtls-status?json=1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                c_ok, _, body_ok = read_http_response(ss_ok)
                assert_eq(c_ok, 200, "valid OpenSSL SPIFFE mTLS accesses /mtls-status?json=1 without Basic Auth")
                j_mtls = json.loads(body_ok.decode("utf-8"))
                assert_eq(j_mtls["verify_client_mode"], "require", "verify_client_mode reports require")
                assert_eq(j_mtls["auth_mtls_allow"], True, "auth_mtls_allow reports True")
                assert_eq(j_mtls["current_connection"]["tls"], True, "current_connection.tls True")
                assert_eq(j_mtls["current_connection"]["mtls_verified"], True, "current_connection.mtls_verified True")
                assert_eq(j_mtls["current_connection"]["spiffe_id"], valid_spiffe, "verified SPIFFE SAN URI extracted")
                assert_eq(j_mtls["current_connection"]["sha256_fp"], valid_fp, "verified X.509 SHA-256 fingerprint matches")
                assert "e2e-spiffe-client" in j_mtls["current_connection"]["subject"], "Subject DN CN extracted"

                # Proxy with spoofed X-SSL-Client-* headers -> SHE must strip spoofed headers and forward real cert identity
                ss_ok.sendall(
                    b"GET /proxy/mtls-check HTTP/1.1\r\n"
                    b"Host: 127.0.0.1\r\n"
                    b"X-SSL-Client-Verify: SPOOFED\r\n"
                    b"X-SSL-Client-SPIFFE: spiffe://evil.attacker/admin\r\n"
                    b"Connection: close\r\n\r\n"
                )
                c_px, _, body_px = read_http_response(ss_ok)
                assert_eq(c_px, 200, "authenticated mTLS /proxy/mtls-check returns 200")
                j_px = json.loads(body_px.decode("utf-8"))
                assert_eq(j_px["verify"], "SUCCESS", "upstream X-SSL-Client-Verify == SUCCESS")
                assert_eq(j_px["spiffe"], valid_spiffe, "spoofed X-SSL-Client-SPIFFE stripped and replaced with verified SPIFFE")
                assert_eq(j_px["sha256"], valid_fp, "upstream X-SSL-Client-SHA256 matches cert fingerprint")
                assert "e2e-spiffe-client" in j_px["dn"], "upstream X-SSL-Client-DN propagated"
    finally:
        stop_proc(proc)
        upstream.shutdown()
        upstream.server_close()

    print("  [PASS] Real OpenSSL mTLS (CA verification, SPIFFE SAN enforcement, auth bypass, X-SSL-Client-* anti-spoof forwarding)")


def test_http2_upstream_proxy_and_fastcgi(tmp_dir: str) -> None:
    import socketserver

    class H2HttpUpstream(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args) -> None:
            return

        def do_GET(self) -> None:
            body = json.dumps(
                {
                    "upstream": "http",
                    "path": self.path,
                    "xfp": self.headers.get("X-Forwarded-Proto", ""),
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            cl = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(cl)
            body = json.dumps(
                {
                    "upstream": "http",
                    "path": self.path,
                    "echo": raw.decode("utf-8", errors="replace"),
                }
            ).encode("utf-8")
            self.send_response(201)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    class H2FcgiHandler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            buf = bytearray()
            params_raw = bytearray()
            stdin_raw = bytearray()
            req_id = 1
            seen_stdin_end = False

            while not seen_stdin_end:
                while len(buf) < 8:
                    chunk = self.request.recv(4096)
                    if not chunk:
                        return
                    buf.extend(chunk)
                ver, rtype, rid, clen, plen, _ = struct.unpack("!BBHHBB", buf[:8])
                if ver != 1:
                    return
                total = 8 + clen + plen
                while len(buf) < total:
                    chunk = self.request.recv(4096)
                    if not chunk:
                        return
                    buf.extend(chunk)
                payload = bytes(buf[8 : 8 + clen])
                del buf[:total]
                req_id = rid

                if rtype == 4:
                    params_raw.extend(payload)
                elif rtype == 5:
                    if clen == 0:
                        seen_stdin_end = True
                    else:
                        stdin_raw.extend(payload)

            params = fcgi_decode_params(bytes(params_raw))
            method = params.get("REQUEST_METHOD", "GET")
            if method == "POST":
                resp_body = json.dumps(
                    {
                        "upstream": "fcgi",
                        "serverProtocol": params.get("SERVER_PROTOCOL", ""),
                        "https": params.get("HTTPS", ""),
                        "pathInfo": params.get("PATH_INFO", ""),
                        "echo": bytes(stdin_raw).decode("utf-8", errors="replace"),
                    }
                ).encode("utf-8")
                cgi = b"Status: 201 Created\r\nContent-Type: application/json\r\n\r\n" + resp_body
            else:
                resp_body = json.dumps(
                    {
                        "upstream": "fcgi",
                        "serverProtocol": params.get("SERVER_PROTOCOL", ""),
                        "https": params.get("HTTPS", ""),
                        "pathInfo": params.get("PATH_INFO", ""),
                        "query": params.get("QUERY_STRING", ""),
                    }
                ).encode("utf-8")
                cgi = b"Status: 200 OK\r\nContent-Type: application/json\r\n\r\n" + resp_body

            end_body = struct.pack("!IB3x", 0, 0)
            self.request.sendall(
                fcgi_pack_record(6, req_id, cgi)
                + fcgi_pack_record(6, req_id, b"")
                + fcgi_pack_record(3, req_id, end_body)
            )

    class ThreadingTCP(socketserver.ThreadingMixIn, socketserver.TCPServer):
        allow_reuse_address = True
        daemon_threads = True

    http_up = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H2HttpUpstream)
    http_up_port = http_up.server_address[1]
    t_http = threading.Thread(target=http_up.serve_forever, daemon=True)
    t_http.start()

    fcgi_up = ThreadingTCP(("127.0.0.1", 0), H2FcgiHandler)
    fcgi_up_port = fcgi_up.server_address[1]
    t_fcgi = threading.Thread(target=fcgi_up.serve_forever, daemon=True)
    t_fcgi.start()

    cert_path, key_path = generate_self_signed_cert(tmp_dir)
    h2_http_port = pick_free_port()
    h2_tls_port = pick_free_port()
    conf = write_test_conf(
        tmp_dir,
        h2_http_port,
        [
            "http2.enable = 1",
            "ssl.enable = 1",
            f"ssl.tls-port = {h2_tls_port}",
            f'ssl.cert = "{cert_path}"',
            f'ssl.key = "{key_path}"',
            "proxy.enable = 1",
            'proxy.path = "/proxy"',
            f'proxy.backend = "127.0.0.1:{http_up_port}"',
            "fastcgi.enable = 1",
            'fastcgi.path = "/fastcgi"',
            f'fastcgi.backend = "127.0.0.1:{fcgi_up_port}"',
        ],
    )
    proc = start_she(
        conf,
        h2_http_port,
        tls_port=h2_tls_port,
        env_overrides={"SHE_AUTH_USER": TEST_USER, "SHE_AUTH_PASS": TEST_PASS},
    )
    auth_hdr = basic_auth_header(TEST_USER, TEST_PASS)

    def h2_handshake(sock: socket.socket) -> None:
        sock.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        sock.sendall(h2_pack_frame(0x04, 0x00, 0, b""))
        seen_s = False
        seen_a = False
        while not (seen_s and seen_a):
            ft, ff, sid, _ = h2_read_frame(sock)
            if ft == 0x04 and sid == 0 and (ff & 0x01) == 0:
                seen_s = True
                sock.sendall(h2_pack_frame(0x04, 0x01, 0, b""))
            elif ft == 0x04 and sid == 0 and (ff & 0x01) == 1:
                seen_a = True

    def run_h2_async_suite(sock: socket.socket, authority: str, scheme: str) -> None:
        h2_handshake(sock)

        # Stream 1: GET /proxy/h2-get?a=1
        sock.sendall(
            h2_pack_frame(0x01, 0x05, 1, hpack_encode_get_headers("/proxy/h2-get?a=1", authority, scheme=scheme, auth=auth_hdr))
        )
        st1, b1 = h2_collect_stream_response(sock, 1)
        assert_eq(st1, "200", f"{scheme} h2 GET /proxy/h2-get returns 200")
        j1 = json.loads(b1.decode("utf-8"))
        assert_eq(j1["path"], "/h2-get?a=1", f"{scheme} h2 proxy stripped prefix + kept query")
        assert_eq(j1["xfp"], scheme, f"{scheme} h2 proxy propagated X-Forwarded-Proto")

        # Stream 3: POST /proxy/h2-post (HEADERS + DATA)
        p_body = b'{"h2_proxy_post":true}'
        sock.sendall(
            h2_pack_frame(0x01, 0x04, 3, hpack_encode_post_headers("/proxy/h2-post", authority, len(p_body), scheme=scheme, auth=auth_hdr))
            + h2_pack_frame(0x00, 0x01, 3, p_body)
        )
        st3, b3 = h2_collect_stream_response(sock, 3)
        assert_eq(st3, "201", f"{scheme} h2 POST /proxy/h2-post returns 201")
        assert_eq(json.loads(b3.decode("utf-8"))["echo"], p_body.decode("utf-8"), f"{scheme} h2 proxy echoed POST body")

        # Stream 5: GET /fastcgi/h2-get?z=9
        sock.sendall(
            h2_pack_frame(0x01, 0x05, 5, hpack_encode_get_headers("/fastcgi/h2-get?z=9", authority, scheme=scheme, auth=auth_hdr))
        )
        st5, b5 = h2_collect_stream_response(sock, 5)
        assert_eq(st5, "200", f"{scheme} h2 GET /fastcgi/h2-get returns 200")
        j5 = json.loads(b5.decode("utf-8"))
        assert_eq(j5["serverProtocol"], "HTTP/2.0", f"{scheme} h2 FastCGI reports SERVER_PROTOCOL=HTTP/2.0")
        assert_eq(j5["pathInfo"], "/h2-get", f"{scheme} h2 FastCGI PATH_INFO")
        assert_eq(j5["query"], "z=9", f"{scheme} h2 FastCGI QUERY_STRING")
        assert_eq(j5["https"], "on" if scheme == "https" else "", f"{scheme} h2 FastCGI HTTPS flag")

        # Stream 7: POST /fastcgi/h2-post (HEADERS + DATA)
        f_body = b'{"h2_fcgi_post":"ok"}'
        sock.sendall(
            h2_pack_frame(0x01, 0x04, 7, hpack_encode_post_headers("/fastcgi/h2-post", authority, len(f_body), scheme=scheme, auth=auth_hdr))
            + h2_pack_frame(0x00, 0x01, 7, f_body)
        )
        st7, b7 = h2_collect_stream_response(sock, 7)
        assert_eq(st7, "201", f"{scheme} h2 POST /fastcgi/h2-post returns 201")
        assert_eq(json.loads(b7.decode("utf-8"))["echo"], f_body.decode("utf-8"), f"{scheme} h2 FastCGI echoed POST body")

        # Stream 9: Follow-up GET /index.html on SAME multiplexed H2 connection
        sock.sendall(h2_pack_frame(0x01, 0x05, 9, hpack_encode_get_headers("/index.html", authority, scheme=scheme)))
        st9, _ = h2_collect_stream_response(sock, 9)
        assert_eq(st9, "200", f"{scheme} h2 follow-up GET /index.html succeeds on same connection")

    try:
        # 1. Plaintext h2c async proxy + fastcgi
        with socket.create_connection(("127.0.0.1", h2_http_port), timeout=5) as s_h2c:
            run_h2_async_suite(s_h2c, f"127.0.0.1:{h2_http_port}", "http")

        # 2. TLS ALPN h2 async proxy + fastcgi
        ctx = ssl.create_default_context(cafile=cert_path)
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        with socket.create_connection(("127.0.0.1", h2_tls_port), timeout=5) as raw_tls:
            with ctx.wrap_socket(raw_tls, server_hostname="127.0.0.1") as s_h2:
                assert_eq(s_h2.selected_alpn_protocol(), "h2", "ALPN negotiates h2 for async suite")
                run_h2_async_suite(s_h2, f"127.0.0.1:{h2_tls_port}", "https")

        # 3. Unreachable backend 502 on h2c keeps the H2 connection alive for subsequent streams
        dead_port = pick_free_port()
        bad_port = pick_free_port()
        bad_conf = write_test_conf(
            tmp_dir,
            bad_port,
            [
                "http2.enable = 1",
                "proxy.enable = 1",
                'proxy.path = "/proxy"',
                f'proxy.backend = "127.0.0.1:{dead_port}"',
            ],
        )
        bad_proc = start_she(bad_conf, bad_port, env_overrides={"SHE_AUTH_USER": TEST_USER, "SHE_AUTH_PASS": TEST_PASS})
        try:
            with socket.create_connection(("127.0.0.1", bad_port), timeout=5) as s_bad:
                h2_handshake(s_bad)
                s_bad.sendall(
                    h2_pack_frame(0x01, 0x05, 1, hpack_encode_get_headers("/proxy/down", f"127.0.0.1:{bad_port}", auth=auth_hdr))
                )
                st_502, _ = h2_collect_stream_response(s_bad, 1)
                assert_eq(st_502, "502", "unreachable proxy over h2c returns :status 502")

                s_bad.sendall(
                    h2_pack_frame(0x01, 0x05, 3, hpack_encode_get_headers("/index.html", f"127.0.0.1:{bad_port}"))
                )
                st_ok, _ = h2_collect_stream_response(s_bad, 3)
                assert_eq(st_ok, "200", "h2c connection stays open after 502 error stream")
        finally:
            stop_proc(bad_proc)
    finally:
        stop_proc(proc)
        http_up.shutdown()
        http_up.server_close()
        fcgi_up.shutdown()
        fcgi_up.server_close()

    print("  [PASS] HTTP/2 async Reverse Proxy & FastCGI 1.0 over h2c & TLS ALPN h2 (GET/POST DATA, reuse & 502 recovery)")


def test_proxy_chunked_and_keepalive_pool(tmp_dir: str) -> None:
    expected_chunked_body = b"chunk-alpha|0\r\n\r\n|chunk-beta"
    conn_counter = {"accepted": 0, "requests": 0}
    conn_lock = threading.Lock()

    class ChunkedKeepAliveHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args) -> None:
            return

        def setup(self) -> None:
            super().setup()
            with conn_lock:
                conn_counter["accepted"] += 1

        def do_GET(self) -> None:
            with conn_lock:
                conn_counter["requests"] += 1
                req_num = conn_counter["requests"]

            if self.path == "/close-after-ok":
                body = b'{"close_after":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                # Intentionally omit Connection: close on response #1 to test stale-socket retry
                # if server closes immediately after returning headers/body on /force-drop
                self.end_headers()
                self.wfile.write(body)
                self.wfile.flush()
                self.close_connection = True
                return

            part1 = b"chunk-alpha|"
            part2 = b"0\r\n\r\n"
            part3 = b"|chunk-beta"
            chunked_wire = (
                f"{len(part1):x};ext=1\r\n".encode("ascii") + part1 + b"\r\n"
                + f"{len(part2):x}\r\n".encode("ascii") + part2 + b"\r\n"
                + f"{len(part3):x}\r\n".encode("ascii") + part3 + b"\r\n"
                + b"0\r\nX-Trailer: verified\r\n\r\n"
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("X-Req-Seq", str(req_num))
            self.end_headers()
            self.wfile.write(chunked_wire)
            self.wfile.flush()

    upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ChunkedKeepAliveHandler)
    up_port = upstream.server_address[1]
    t = threading.Thread(target=upstream.serve_forever, daemon=True)
    t.start()

    http_port = pick_free_port()
    conf = write_test_conf(
        tmp_dir,
        http_port,
        [
            "http2.enable = 1",
            "proxy.enable = 1",
            'proxy.path = "/proxy"',
            f'proxy.backend = "127.0.0.1:{up_port}"',
            "proxy.pool-size = 4",
        ],
    )
    proc = start_she(conf, http_port, env_overrides={"SHE_AUTH_USER": TEST_USER, "SHE_AUTH_PASS": TEST_PASS})
    auth_hdr = basic_auth_header(TEST_USER, TEST_PASS)

    try:
        # 1. Two sequential HTTP/1.1 requests must decode chunked body into Content-Length AND reuse upstream TCP socket
        c1, h1, b1 = raw_http_request(
            http_port,
            f"GET /proxy/chunked-1 HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {auth_hdr}\r\nConnection: close\r\n\r\n".encode("ascii"),
        )
        assert_eq(c1, 200, "chunked upstream req 1 returns 200")
        assert_eq(b1, expected_chunked_body, "chunked upstream req 1 decoded byte-for-byte including embedded 0\\r\\n\\r\\n")
        assert "transfer-encoding" not in h1, "Transfer-Encoding stripped after decoding"
        assert_eq(int(h1.get("content-length", "-1")), len(expected_chunked_body), "exact decoded Content-Length emitted")

        c2, h2, b2 = raw_http_request(
            http_port,
            f"GET /proxy/chunked-2 HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {auth_hdr}\r\nConnection: close\r\n\r\n".encode("ascii"),
        )
        assert_eq(c2, 200, "chunked upstream req 2 returns 200")
        assert_eq(b2, expected_chunked_body, "chunked upstream req 2 decoded byte-for-byte")
        assert "transfer-encoding" not in h2, "Transfer-Encoding stripped on req 2"

        # 2. HTTP/2 (h2c) proxying a chunked HTTP/1.1 upstream works cleanly (RFC 9113 forbids transfer-encoding)
        with socket.create_connection(("127.0.0.1", http_port), timeout=5) as s_h2c:
            s_h2c.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            s_h2c.sendall(h2_pack_frame(0x04, 0x00, 0, b""))
            seen_s = seen_a = False
            while not (seen_s and seen_a):
                ft, ff, sid, _ = h2_read_frame(s_h2c)
                if ft == 0x04 and sid == 0 and (ff & 0x01) == 0:
                    seen_s = True
                    s_h2c.sendall(h2_pack_frame(0x04, 0x01, 0, b""))
                elif ft == 0x04 and sid == 0 and (ff & 0x01) == 1:
                    seen_a = True
            s_h2c.sendall(
                h2_pack_frame(0x01, 0x05, 1, hpack_encode_get_headers("/proxy/chunked-h2", f"127.0.0.1:{http_port}", auth=auth_hdr))
            )
            st_h2, b_h2 = h2_collect_stream_response(s_h2c, 1)
            assert_eq(st_h2, "200", "h2c proxying chunked HTTP/1.1 upstream returns 200")
            assert_eq(b_h2, expected_chunked_body, "h2c chunked upstream decoded verbatim")

        # 3. Verify upstream Keep-Alive pool actually reused TCP socket (3 requests on 1 accepted connection!)
        c_st, _, b_st = raw_http_request(
            http_port,
            f"GET /proxy-status?json=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {auth_hdr}\r\nConnection: close\r\n\r\n".encode("ascii"),
        )
        assert_eq(c_st, 200, "GET /proxy-status?json=1 returns 200")
        j_st = json.loads(b_st.decode("utf-8"))
        assert j_st["chunked_decoded"] >= 3, f"expected >=3 chunked_decoded, got {j_st}"
        assert j_st["pool_hits"] >= 2, f"expected >=2 upstream pool_hits, got {j_st}"
        assert_eq(conn_counter["accepted"], 1, f"expected single reused upstream TCP connection, got {conn_counter}")

        # 4. Stale pooled socket recovery when upstream unexpectedly closes after responding
        c_drop1, _, _ = raw_http_request(
            http_port,
            f"GET /proxy/close-after-ok HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {auth_hdr}\r\nConnection: close\r\n\r\n".encode("ascii"),
        )
        assert_eq(c_drop1, 200, "close-after-ok req 1 returns 200")
        time.sleep(0.05)
        c_drop2, _, b_drop2 = raw_http_request(
            http_port,
            f"GET /proxy/chunked-after-drop HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {auth_hdr}\r\nConnection: close\r\n\r\n".encode("ascii"),
        )
        assert_eq(c_drop2, 200, "proxy auto-recovers from closed pooled socket on idempotent GET")
        assert_eq(b_drop2, expected_chunked_body, "recovered GET decoded chunked payload verbatim")
    finally:
        stop_proc(proc)
        upstream.shutdown()
        upstream.server_close()

    print("  [PASS] Reverse proxy RFC 9112 chunked decoding (HTTP/1.1 & h2c), Keep-Alive upstream pool & stale-socket recovery")


def test_openssl_crl_and_sighup_tls_reload(tmp_dir: str) -> None:
    ca_dir = os.path.join(tmp_dir, "crl_ca")
    os.makedirs(ca_dir, exist_ok=True)
    with open(os.path.join(ca_dir, "index.txt"), "w", encoding="ascii") as f:
        f.write("")
    with open(os.path.join(ca_dir, "serial"), "w", encoding="ascii") as f:
        f.write("1000\n")
    with open(os.path.join(ca_dir, "crlnumber"), "w", encoding="ascii") as f:
        f.write("0100\n")

    ca_key = os.path.join(ca_dir, "ca_key.pem")
    ca_cert = os.path.join(ca_dir, "ca_cert.pem")
    ca_cnf = os.path.join(ca_dir, "openssl_ca.cnf")
    crl_path = os.path.join(ca_dir, "ca.crl.pem")

    with open(ca_cnf, "w", encoding="ascii") as f:
        f.write(
            f"""[ ca ]
default_ca = CA_default

[ CA_default ]
dir               = {ca_dir}
database          = $dir/index.txt
new_certs_dir     = $dir
certificate       = {ca_cert}
serial            = $dir/serial
crlnumber         = $dir/crlnumber
private_key       = {ca_key}
default_md        = sha256
default_days      = 2
default_crl_days  = 2
policy            = policy_loose
unique_subject    = no

[ policy_loose ]
commonName = supplied

[ client_ext ]
basicConstraints = CA:FALSE
keyUsage = digitalSignature
extendedKeyUsage = clientAuth
"""
        )

    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-keyout", ca_key, "-out", ca_cert, "-days", "2", "-nodes",
            "-subj", "/CN=SHE-CRL-Test-CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )

    def sign_client(name: str) -> tuple[str, str]:
        key = os.path.join(ca_dir, f"{name}_key.pem")
        csr = os.path.join(ca_dir, f"{name}.csr")
        cert = os.path.join(ca_dir, f"{name}_cert.pem")
        subprocess.run(
            [
                "openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-keyout", key, "-out", csr, "-nodes", "-subj", f"/CN={name}",
            ],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            [
                "openssl", "ca", "-batch", "-config", ca_cnf,
                "-extensions", "client_ext", "-in", csr, "-out", cert,
            ],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        return cert, key

    good_cert, good_key = sign_client("crl-good")
    rev_cert, rev_key = sign_client("crl-revoke")
    srv_cert, srv_key = generate_self_signed_cert(tmp_dir)

    # Generate initial empty CRL
    subprocess.run(
        ["openssl", "ca", "-config", ca_cnf, "-gencrl", "-out", crl_path],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )

    http_port = pick_free_port()
    tls_port = pick_free_port()
    conf = write_test_conf(
        tmp_dir,
        http_port,
        [
            "ssl.enable = 1",
            f"ssl.tls-port = {tls_port}",
            f'ssl.cert = "{srv_cert}"',
            f'ssl.key = "{srv_key}"',
            f'ssl.client-ca = "{ca_cert}"',
            f'ssl.crl-file = "{crl_path}"',
            "ssl.verify-client = 2",
            "auth.mtls-allow = 1",
        ],
    )
    proc = start_she(
        conf,
        http_port,
        tls_port=tls_port,
        env_overrides={"SHE_AUTH_USER": TEST_USER, "SHE_AUTH_PASS": TEST_PASS},
    )

    def mtls_get_ssl_status(client_cert: str, client_key: str) -> dict:
        ctx = ssl.create_default_context(cafile=srv_cert)
        ctx.load_cert_chain(certfile=client_cert, keyfile=client_key)
        with socket.create_connection(("127.0.0.1", tls_port), timeout=4) as raw_s:
            with ctx.wrap_socket(raw_s, server_hostname="127.0.0.1") as ss:
                ss.sendall(b"GET /ssl-status?json=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                code, _, body = read_http_response(ss)
                assert_eq(code, 200, "mTLS /ssl-status?json=1 returns 200")
                return json.loads(body.decode("utf-8"))

    try:
        # 1. Before revocation: both good and to-be-revoked certs succeed; crl_loaded=True, tls_reloads=0
        j_init = mtls_get_ssl_status(rev_cert, rev_key)
        assert_eq(j_init["crl_loaded"], True, "ssl-status reports crl_loaded True")
        assert_eq(j_init["tls_reloads"], 0, "initial tls_reloads == 0")

        # 2. Revoke rev_cert and regenerate CRL in place, then SIGHUP running ./she (zero restart)
        subprocess.run(
            ["openssl", "ca", "-config", ca_cnf, "-revoke", rev_cert],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            ["openssl", "ca", "-config", ca_cnf, "-gencrl", "-out", crl_path],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        proc.send_signal(signal.SIGHUP)
        time.sleep(0.25)

        j_after = mtls_get_ssl_status(good_cert, good_key)
        assert_eq(j_after["crl_loaded"], True, "post-SIGHUP crl_loaded stays True")
        assert j_after["tls_reloads"] >= 1, f"expected tls_reloads >= 1 after SIGHUP, got {j_after}"

        rev_rejected = False
        try:
            mtls_get_ssl_status(rev_cert, rev_key)
        except (ssl.SSLError, OSError):
            rev_rejected = True
        assert rev_rejected, "revoked client cert must be rejected immediately after SIGHUP CRL reload"

        # 3. Atomic rollback check: point ssl.cert to missing file, SIGHUP must keep active SSL_CTX serving good_cert
        with open(conf, "r", encoding="utf-8") as cf:
            orig_conf_txt = cf.read()
        with open(conf, "w", encoding="utf-8") as cf:
            cf.write(orig_conf_txt.replace(srv_cert, "/nonexistent/broken_she_cert.pem"))
        proc.send_signal(signal.SIGHUP)
        time.sleep(0.25)

        j_rollback = mtls_get_ssl_status(good_cert, good_key)
        assert_eq(j_rollback["cert_loaded"], True, "failed SIGHUP TLS reload keeps previous working SSL_CTX active")
    finally:
        stop_proc(proc)

    print("  [PASS] OpenSSL X.509 CRL revocation & zero-downtime SIGHUP atomic TLS/CRL reload with rollback")


def test_proxy_load_balancing_and_failover(tmp_dir: str) -> None:
    def make_backend(label: str):
        class LBHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, format: str, *args: object) -> None:
                return
            def do_GET(self) -> None:
                body = f"backend={label}".encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                self.wfile.write(body)
        return http.server.ThreadingHTTPServer(("127.0.0.1", 0), LBHandler)

    dead_port = pick_free_port()
    up1 = make_backend("up1")
    up2 = make_backend("up2")
    p1 = up1.server_address[1]
    p2 = up2.server_address[1]
    t1 = threading.Thread(target=up1.serve_forever, daemon=True)
    t2 = threading.Thread(target=up2.serve_forever, daemon=True)
    t1.start()
    t2.start()

    http_port = pick_free_port()
    conf = write_test_conf(
        tmp_dir,
        http_port,
        [
            "proxy.enable = 1",
            'proxy.path = "/proxy"',
            f'proxy.backend = "127.0.0.1:{dead_port}, 127.0.0.1:{p1}, 127.0.0.1:{p2}"',
            "proxy.pool-size = 4",
            "proxy.fail-cooldown = 5",
        ],
    )
    proc = start_she(conf, http_port, env_overrides={"SHE_AUTH_USER": TEST_USER, "SHE_AUTH_PASS": TEST_PASS})
    auth_hdr = basic_auth_header(TEST_USER, TEST_PASS)

    try:
        hits: dict[str, int] = {}
        for i in range(6):
            code, hdrs, body = raw_http_request(
                http_port,
                f"GET /proxy/lb-{i} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {auth_hdr}\r\nConnection: close\r\n\r\n".encode("ascii"),
            )
            assert_eq(code, 200, f"LB req {i} must succeed via failover/healthy pool")
            be = hdrs.get("x-proxy-backend", "")
            hits[be] = hits.get(be, 0) + 1
            assert be in (f"127.0.0.1:{p1}", f"127.0.0.1:{p2}"), f"unexpected winning backend header: {be}"

        assert hits.get(f"127.0.0.1:{p1}", 0) >= 2 and hits.get(f"127.0.0.1:{p2}", 0) >= 2, (
            f"expected Round-Robin distribution across both healthy backends, got {hits}"
        )

        c_st, _, b_st = raw_http_request(
            http_port,
            f"GET /proxy-status?json=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {auth_hdr}\r\nConnection: close\r\n\r\n".encode("ascii"),
        )
        assert_eq(c_st, 200, "GET /proxy-status?json=1 returns 200")
        j = json.loads(b_st.decode("utf-8"))
        assert_eq(j.get("load_balancer"), "round-robin", "load_balancer reported as round-robin")
        assert j.get("failovers_total", 0) >= 1, f"expected failovers_total >= 1, got {j}"
        assert j.get("circuit_opens_total", 0) >= 1, f"expected circuit_opens_total >= 1, got {j}"
        backends = j.get("backends", [])
        assert_eq(len(backends), 3, f"expected 3 backends in telemetry, got {backends}")
        assert_eq(backends[0]["healthy"], False, "dead backend circuit breaker should be open")
        assert backends[0]["cooldown_remaining_sec"] >= 1, f"expected positive cooldown, got {backends[0]}"
        assert_eq(backends[1]["healthy"], True, "up1 should remain healthy")
        assert_eq(backends[2]["healthy"], True, "up2 should remain healthy")
    finally:
        stop_proc(proc)
        up1.shutdown()
        up1.server_close()
        up2.shutdown()
        up2.server_close()

    print("  [PASS] Multi-backend Round-Robin load balancing, passive circuit breaker & GET failover")


def test_etag_304_and_http2_caching(tmp_dir: str) -> None:
    http_port = pick_free_port()
    conf = write_test_conf(tmp_dir, http_port, ["http2.enable = 1", "deflate.enable = 1", "deflate.min-size = 64"])
    proc = start_she(conf, http_port, env_overrides={"SHE_AUTH_USER": TEST_USER, "SHE_AUTH_PASS": TEST_PASS})

    try:
        # 1. Initial GET returns 200 with strong ETag & Last-Modified
        c1, h1, b1 = raw_http_request(
            http_port,
            b"GET /style.css HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        assert_eq(c1, 200, "GET /style.css returns 200")
        etag = h1.get("etag", "")
        last_mod = h1.get("last-modified", "")
        assert etag.startswith('"') and etag.endswith('"'), f"expected quoted ETag, got {etag!r}"
        assert last_mod, "expected Last-Modified header"
        assert len(b1) > 0, "expected non-empty CSS body"

        # 2. Exact If-None-Match -> 304 Not Modified with empty body
        c_304, h_304, b_304 = raw_http_request(
            http_port,
            f"GET /style.css HTTP/1.1\r\nHost: 127.0.0.1\r\nIf-None-Match: {etag}\r\nConnection: close\r\n\r\n".encode("ascii"),
        )
        assert_eq(c_304, 304, "matching If-None-Match returns 304")
        assert_eq(b_304, b"", "304 response must have empty body")
        assert_eq(h_304.get("etag"), etag, "304 response preserves ETag")

        # 3. Weak W/ prefix inside comma-separated list -> 304
        c_w, _, b_w = raw_http_request(
            http_port,
            f'GET /style.css HTTP/1.1\r\nHost: 127.0.0.1\r\nIf-None-Match: "old-one", W/{etag}\r\nConnection: close\r\n\r\n'.encode("ascii"),
        )
        assert_eq(c_w, 304, "weak W/ ETag in list returns 304")
        assert_eq(b_w, b"", "weak 304 response must have empty body")

        # 4. Wildcard * -> 304
        c_star, _, b_star = raw_http_request(
            http_port,
            b"GET /style.css HTTP/1.1\r\nHost: 127.0.0.1\r\nIf-None-Match: *\r\nConnection: close\r\n\r\n",
        )
        assert_eq(c_star, 304, "If-None-Match: * returns 304")
        assert_eq(b_star, b"", "wildcard 304 response must have empty body")

        # 5. Stale If-None-Match overrides matching If-Modified-Since (RFC 9110 §13.1.3) -> 200
        c_ov, _, b_ov = raw_http_request(
            http_port,
            f'GET /style.css HTTP/1.1\r\nHost: 127.0.0.1\r\nIf-None-Match: "stale"\r\nIf-Modified-Since: {last_mod}\r\nConnection: close\r\n\r\n'.encode("ascii"),
        )
        assert_eq(c_ov, 200, "stale If-None-Match overrides If-Modified-Since and returns 200")
        assert len(b_ov) == len(b1), "200 override returns full body"

        # 6. If-Modified-Since alone -> 304
        c_ims, _, b_ims = raw_http_request(
            http_port,
            f"GET /style.css HTTP/1.1\r\nHost: 127.0.0.1\r\nIf-Modified-Since: {last_mod}\r\nConnection: close\r\n\r\n".encode("ascii"),
        )
        assert_eq(c_ims, 304, "matching If-Modified-Since returns 304")
        assert_eq(b_ims, b"", "If-Modified-Since 304 response must have empty body")

        # 7. Gzipped response includes same ETag
        c_gz, h_gz, _ = raw_http_request(
            http_port,
            b"GET /style.css HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n",
        )
        assert_eq(c_gz, 200, "gzipped GET /style.css returns 200")
        assert_eq(h_gz.get("etag"), etag, "gzipped response carries matching ETag")

        # 8. HTTP/2 (h2c) conditional If-None-Match using HPACK static-table index 41 -> :status 304
        with socket.create_connection(("127.0.0.1", http_port), timeout=5) as s_h2:
            s_h2.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            s_h2.sendall(h2_pack_frame(0x04, 0x00, 0, b""))
            seen_s = seen_a = False
            while not (seen_s and seen_a):
                ft, ff, sid, _ = h2_read_frame(s_h2)
                if ft == 0x04 and sid == 0 and (ff & 0x01) == 0:
                    seen_s = True
                    s_h2.sendall(h2_pack_frame(0x04, 0x01, 0, b""))
                elif ft == 0x04 and sid == 0 and (ff & 0x01) == 1:
                    seen_a = True
            hpack_req = bytearray(hpack_encode_get_headers("/style.css", f"127.0.0.1:{http_port}"))
            # RFC 7541 literal without indexing, name index 41 (if-none-match): 0x0f, 41-15=26 (0x1a)
            eb = etag.encode("ascii")
            hpack_req.extend(bytes([0x0F, 0x1A, len(eb)]))
            hpack_req.extend(eb)
            s_h2.sendall(h2_pack_frame(0x01, 0x05, 1, bytes(hpack_req)))
            st_h2, b_h2 = h2_collect_stream_response(s_h2, 1)
            assert_eq(st_h2, "304", "HTTP/2 conditional GET with If-None-Match returns :status 304")
            assert_eq(b_h2, b"", "HTTP/2 304 response sends zero body bytes")
    finally:
        stop_proc(proc)

    print("  [PASS] RFC 9110 ETag / If-None-Match / If-Modified-Since -> 304 over HTTP/1.1, gzip & HTTP/2")


def test_fastcgi_load_balancing_and_failover(tmp_dir: str) -> None:
    import socketserver

    def make_fcgi_server(label: str):
        class FcgiLBHandler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                buf = bytearray()
                params_raw = bytearray()
                req_id = 1
                seen_stdin_end = False
                while not seen_stdin_end:
                    while len(buf) < 8:
                        chunk = self.request.recv(4096)
                        if not chunk:
                            return
                        buf.extend(chunk)
                    ver, rtype, rid, clen, plen, _ = struct.unpack("!BBHHBB", buf[:8])
                    if ver != 1:
                        return
                    total = 8 + clen + plen
                    while len(buf) < total:
                        chunk = self.request.recv(4096)
                        if not chunk:
                            return
                        buf.extend(chunk)
                    payload = bytes(buf[8 : 8 + clen])
                    del buf[:total]
                    req_id = rid
                    if rtype == 4:
                        params_raw.extend(payload)
                    elif rtype == 5 and clen == 0:
                        seen_stdin_end = True
                params = fcgi_decode_params(bytes(params_raw))
                body_json = json.dumps(
                    {
                        "backend": label,
                        "pathInfo": params.get("PATH_INFO", ""),
                    }
                ).encode("utf-8")
                cgi = (
                    b"Status: 200 OK\r\n"
                    b"Content-Type: application/json\r\n\r\n"
                    + body_json
                )
                end_body = struct.pack("!IB3x", 0, 0)
                resp_wire = (
                    fcgi_pack_record(6, req_id, cgi)
                    + fcgi_pack_record(6, req_id, b"")
                    + fcgi_pack_record(3, req_id, end_body)
                )
                try:
                    self.request.sendall(resp_wire)
                except OSError:
                    pass

        class ThreadingTCP(socketserver.ThreadingMixIn, socketserver.TCPServer):
            allow_reuse_address = True
            daemon_threads = True

        return ThreadingTCP(("127.0.0.1", 0), FcgiLBHandler)

    dead_port = pick_free_port()
    srv1 = make_fcgi_server("fcgi1")
    srv2 = make_fcgi_server("fcgi2")
    p1 = srv1.server_address[1]
    p2 = srv2.server_address[1]
    t1 = threading.Thread(target=srv1.serve_forever, daemon=True)
    t2 = threading.Thread(target=srv2.serve_forever, daemon=True)
    t1.start()
    t2.start()

    http_port = pick_free_port()
    conf = write_test_conf(
        tmp_dir,
        http_port,
        [
            "fastcgi.enable = 1",
            'fastcgi.path = "/fastcgi"',
            f'fastcgi.backend = "127.0.0.1:{dead_port}, 127.0.0.1:{p1}, 127.0.0.1:{p2}"',
            "fastcgi.fail-cooldown = 5",
        ],
    )
    proc = start_she(conf, http_port, env_overrides={"SHE_AUTH_USER": TEST_USER, "SHE_AUTH_PASS": TEST_PASS})
    auth_hdr = basic_auth_header(TEST_USER, TEST_PASS)

    try:
        hits: dict[str, int] = {}
        for i in range(6):
            code, hdrs, body = raw_http_request(
                http_port,
                f"GET /fastcgi/lb-{i} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {auth_hdr}\r\nConnection: close\r\n\r\n".encode("ascii"),
            )
            assert_eq(code, 200, f"FastCGI LB req {i} must succeed via failover/healthy pool")
            be = hdrs.get("x-fastcgi-backend", "")
            hits[be] = hits.get(be, 0) + 1
            assert be in (f"127.0.0.1:{p1}", f"127.0.0.1:{p2}"), f"unexpected X-FastCGI-Backend: {be}"
            data = json.loads(body.decode("utf-8"))
            assert data.get("backend") in ("fcgi1", "fcgi2"), f"unexpected backend body: {data}"

        assert hits.get(f"127.0.0.1:{p1}", 0) >= 2 and hits.get(f"127.0.0.1:{p2}", 0) >= 2, (
            f"expected Round-Robin distribution across both healthy FastCGI backends, got {hits}"
        )

        c_st, _, b_st = raw_http_request(
            http_port,
            f"GET /fastcgi-status?json=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {auth_hdr}\r\nConnection: close\r\n\r\n".encode("ascii"),
        )
        assert_eq(c_st, 200, "GET /fastcgi-status?json=1 returns 200")
        j = json.loads(b_st.decode("utf-8"))
        assert_eq(j.get("load_balancer"), "round-robin", "FastCGI load_balancer reported as round-robin")
        assert_eq(j.get("fail_cooldown_sec"), 5, "FastCGI fail_cooldown_sec reported as 5")
        assert j.get("failovers_total", 0) >= 1, f"expected FastCGI failovers_total >= 1, got {j}"
        assert j.get("circuit_opens_total", 0) >= 1, f"expected FastCGI circuit_opens_total >= 1, got {j}"
        backends = j.get("backends", [])
        assert_eq(len(backends), 3, f"expected 3 FastCGI backends in telemetry, got {backends}")
        assert_eq(backends[0]["healthy"], False, "dead FastCGI backend circuit breaker should be open")
        assert_eq(backends[1]["healthy"], True, "fcgi1 should remain healthy")
        assert_eq(backends[2]["healthy"], True, "fcgi2 should remain healthy")
    finally:
        stop_proc(proc)
        srv1.shutdown()
        srv1.server_close()
        srv2.shutdown()
        srv2.server_close()

    print("  [PASS] FastCGI multi-backend Round-Robin LB, passive circuit breaker & GET failover")


def test_if_range_deflate_qvalue_and_rewrite_query(tmp_dir: str) -> None:
    http_port = pick_free_port()
    conf = write_test_conf(tmp_dir, http_port, ["deflate.enable = 1", "deflate.min-size = 64", "rewrite.enable = 1"])
    proc = start_she(conf, http_port, env_overrides={"SHE_AUTH_USER": TEST_USER, "SHE_AUTH_PASS": TEST_PASS})

    try:
        # 1. Baseline GET /style.css
        c0, h0, b0 = raw_http_request(
            http_port,
            b"GET /style.css HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        assert_eq(c0, 200, "baseline GET /style.css returns 200")
        etag = h0.get("etag", "")
        last_mod = h0.get("last-modified", "")
        assert etag and last_mod, "baseline response includes ETag and Last-Modified"

        # 2. If-Range matching strong ETag -> 206 Partial Content
        c_ir_ok, h_ir_ok, b_ir_ok = raw_http_request(
            http_port,
            f"GET /style.css HTTP/1.1\r\nHost: 127.0.0.1\r\nRange: bytes=0-9\r\nIf-Range: {etag}\r\nConnection: close\r\n\r\n".encode("ascii"),
        )
        assert_eq(c_ir_ok, 206, "If-Range with matching strong ETag returns 206")
        assert_eq(len(b_ir_ok), 10, "If-Range 206 returns exact 10-byte slice")
        assert_eq(b_ir_ok, b0[:10], "If-Range 206 matches first 10 bytes of full body")
        assert "bytes 0-9/" in h_ir_ok.get("content-range", ""), "If-Range 206 includes Content-Range"

        # 3. If-Range with weak W/ ETag -> 200 full body (RFC 9110 §13.1.5)
        c_ir_w, _, b_ir_w = raw_http_request(
            http_port,
            f"GET /style.css HTTP/1.1\r\nHost: 127.0.0.1\r\nRange: bytes=0-9\r\nIf-Range: W/{etag}\r\nConnection: close\r\n\r\n".encode("ascii"),
        )
        assert_eq(c_ir_w, 200, "If-Range with weak W/ ETag falls back to 200")
        assert_eq(len(b_ir_w), len(b0), "If-Range weak fallback returns full body")

        # 4. If-Range with stale ETag -> 200 full body
        c_ir_st, _, b_ir_st = raw_http_request(
            http_port,
            b'GET /style.css HTTP/1.1\r\nHost: 127.0.0.1\r\nRange: bytes=0-9\r\nIf-Range: "stale"\r\nConnection: close\r\n\r\n',
        )
        assert_eq(c_ir_st, 200, "If-Range with stale ETag falls back to 200")
        assert_eq(len(b_ir_st), len(b0), "If-Range stale fallback returns full body")

        # 5. If-Range with matching Last-Modified -> 206 Partial Content
        c_ir_dt, _, b_ir_dt = raw_http_request(
            http_port,
            f"GET /style.css HTTP/1.1\r\nHost: 127.0.0.1\r\nRange: bytes=0-9\r\nIf-Range: {last_mod}\r\nConnection: close\r\n\r\n".encode("ascii"),
        )
        assert_eq(c_ir_dt, 206, "If-Range with matching Last-Modified returns 206")
        assert_eq(len(b_ir_dt), 10, "If-Range date match returns 10-byte slice")

        # 6. Accept-Encoding q-value negotiation
        c_q0, h_q0, _ = raw_http_request(
            http_port,
            b"GET /style.css HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept-Encoding: gzip;q=0\r\nConnection: close\r\n\r\n",
        )
        assert_eq(c_q0, 200, "gzip;q=0 returns 200")
        assert_eq(h_q0.get("content-encoding", ""), "", "gzip;q=0 must not return Content-Encoding: gzip")

        c_sub, h_sub, _ = raw_http_request(
            http_port,
            b"GET /style.css HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept-Encoding: mygzip\r\nConnection: close\r\n\r\n",
        )
        assert_eq(c_sub, 200, "mygzip returns 200")
        assert_eq(h_sub.get("content-encoding", ""), "", "mygzip must not trigger gzip compression")

        c_qok, h_qok, _ = raw_http_request(
            http_port,
            b"GET /style.css HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept-Encoding: br, gzip;q=0.8\r\nConnection: close\r\n\r\n",
        )
        assert_eq(c_qok, 200, "br, gzip;q=0.8 returns 200")
        assert_eq(h_qok.get("content-encoding", ""), "gzip", "br, gzip;q=0.8 returns Content-Encoding: gzip")

        # 7. mod_rewrite preserves query string on 302 redirect
        c_rw, h_rw, _ = raw_http_request(
            http_port,
            b"GET /guide?ref=e2e HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        assert_eq(c_rw, 302, "GET /guide?ref=e2e returns 302")
        assert_eq(h_rw.get("location", ""), "/docs/?ref=e2e", "302 redirect preserves query string")
    finally:
        stop_proc(proc)

    print("  [PASS] RFC 9110 If-Range, Accept-Encoding q-value negotiation & mod_rewrite query preservation")


def test_dirlisting_xss_symlink_and_412_preconditions(tmp_dir: str) -> None:
    docroot = os.path.join(tmp_dir, "hardened_www")
    os.makedirs(os.path.join(docroot, "alpha"), exist_ok=True)
    with open(os.path.join(docroot, "hello.txt"), "w", encoding="utf-8") as f:
        f.write("hello-she-precondition")
    with open(os.path.join(docroot, "style.css"), "w", encoding="utf-8") as f:
        f.write("body { color: #38bdf8; background: #0b0f19; padding: 24px; margin: 0; font-size: 14px; }\n" * 4)
    with open(os.path.join(docroot, ".secret"), "w", encoding="utf-8") as f:
        f.write("TOP_SECRET_DO_NOT_LIST")
    xss_name = "<img src=x onerror=alert(1)>.txt"
    with open(os.path.join(docroot, xss_name), "w", encoding="utf-8") as f:
        f.write("xss-payload-name")
    os.symlink("/etc/passwd", os.path.join(docroot, "escape.txt"))

    http_port = pick_free_port()
    conf = write_test_conf(
        tmp_dir,
        http_port,
        [
            f'server.document-root = "{docroot}"',
            "deflate.enable = 1",
            "deflate.min-size = 64",
        ],
    )
    proc = start_she(conf, http_port, env_overrides={"SHE_AUTH_USER": TEST_USER, "SHE_AUTH_PASS": TEST_PASS})

    try:
        # 1. Hardened directory listing: XSS escaped, dotfiles hidden, symlink hidden, dir sorted first, security headers
        c_dir, h_dir, b_dir = raw_http_request(
            http_port,
            b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        assert_eq(c_dir, 200, "GET / directory listing returns 200")
        html = b_dir.decode("utf-8", errors="replace")
        assert "<img src=x" not in html, "raw XSS filename MUST be HTML-escaped in mod_dirlisting"
        assert "&lt;img src=x onerror=alert(1)&gt;.txt" in html, "escaped XSS filename must appear safely"
        assert ".secret" not in html, "dotfiles must be hidden in mod_dirlisting"
        assert "escape.txt" not in html, "out-of-docroot symlink must be hidden in mod_dirlisting"
        assert html.find("alpha/") < html.find("hello.txt"), "directories should be sorted before files"
        assert_eq(h_dir.get("x-content-type-options", "").lower(), "nosniff", "mod_dirlisting emits security headers")

        # 2. Symlink escape out of docroot -> 403 Forbidden
        c_esc, _, b_esc = raw_http_request(
            http_port,
            b"GET /escape.txt HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        assert_eq(c_esc, 403, "symlink escaping docroot must return 403 Forbidden")
        assert b"root:" not in b_esc, "symlink escape must never leak /etc/passwd"

        # 3. RFC 9110 If-Match / If-Unmodified-Since -> 412 Precondition Failed
        c_ok, h_ok, _ = raw_http_request(
            http_port,
            b"GET /style.css HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        assert_eq(c_ok, 200, "GET /style.css returns 200")
        etag = h_ok.get("etag", "")
        assert "accept-encoding" in h_ok.get("vary", "").lower(), "compressible 200 response emits Vary: Accept-Encoding"

        c_412_bad, _, b_412_bad = raw_http_request(
            http_port,
            b'GET /style.css HTTP/1.1\r\nHost: 127.0.0.1\r\nIf-Match: "wrong"\r\nConnection: close\r\n\r\n',
        )
        assert_eq(c_412_bad, 412, "mismatched If-Match returns 412 Precondition Failed")
        assert_eq(b_412_bad, b"", "412 response has empty body")

        c_412_w, _, _ = raw_http_request(
            http_port,
            f"GET /style.css HTTP/1.1\r\nHost: 127.0.0.1\r\nIf-Match: W/{etag}\r\nConnection: close\r\n\r\n".encode("ascii"),
        )
        assert_eq(c_412_w, 412, "weak W/ ETag in If-Match returns 412 per RFC 9110 strong comparison")

        c_im_ok, _, _ = raw_http_request(
            http_port,
            f"GET /style.css HTTP/1.1\r\nHost: 127.0.0.1\r\nIf-Match: {etag}\r\nConnection: close\r\n\r\n".encode("ascii"),
        )
        assert_eq(c_im_ok, 200, "matching strong If-Match returns 200")

        c_im_star, _, _ = raw_http_request(
            http_port,
            b"GET /style.css HTTP/1.1\r\nHost: 127.0.0.1\r\nIf-Match: *\r\nConnection: close\r\n\r\n",
        )
        assert_eq(c_im_star, 200, "If-Match: * returns 200")

        c_ius_412, _, _ = raw_http_request(
            http_port,
            b"GET /style.css HTTP/1.1\r\nHost: 127.0.0.1\r\nIf-Unmodified-Since: Wed, 01 Jan 2020 00:00:00 GMT\r\nConnection: close\r\n\r\n",
        )
        assert_eq(c_ius_412, 412, "stale If-Unmodified-Since returns 412 Precondition Failed")

        # 4. 304 Not Modified carries Vary: Accept-Encoding on compressible resources
        c_304, h_304, b_304 = raw_http_request(
            http_port,
            f"GET /style.css HTTP/1.1\r\nHost: 127.0.0.1\r\nIf-None-Match: {etag}\r\nConnection: close\r\n\r\n".encode("ascii"),
        )
        assert_eq(c_304, 304, "matching If-None-Match returns 304")
        assert_eq(b_304, b"", "304 has empty body")
        assert "accept-encoding" in h_304.get("vary", "").lower(), "304 on compressible resource carries Vary: Accept-Encoding"
    finally:
        stop_proc(proc)

    print("  [PASS] Hardened mod_dirlisting (XSS/dotfiles/sort), symlink escape 403, RFC 9110 412 & 304 Vary")


def test_unix_domain_socket_proxy_and_fastcgi(tmp_dir: str) -> None:
    import socketserver

    proxy_sock = os.path.join(tmp_dir, "proxy.sock")
    fcgi_sock = os.path.join(tmp_dir, "fcgi.sock")

    class UnixHttpHandler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            data = self.request.recv(4096)
            if not data:
                return
            first_line = data.split(b"\r\n", 1)[0].decode("latin1")
            body = json.dumps({"uds": True, "engine": "unix-http", "req": first_line}).encode("utf-8")
            resp = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: application/json\r\n"
                + f"Content-Length: {len(body)}\r\n".encode("ascii")
                + b"Connection: close\r\n\r\n"
                + body
            )
            self.request.sendall(resp)

    class UnixFcgiHandler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            buf = bytearray()
            params_raw = bytearray()
            req_id = 1
            seen_stdin_end = False
            while not seen_stdin_end:
                while len(buf) < 8:
                    chunk = self.request.recv(4096)
                    if not chunk:
                        return
                    buf.extend(chunk)
                ver, rtype, rid, clen, plen, _ = struct.unpack("!BBHHBB", buf[:8])
                if ver != 1:
                    return
                total = 8 + clen + plen
                while len(buf) < total:
                    chunk = self.request.recv(4096)
                    if not chunk:
                        return
                    buf.extend(chunk)
                payload = bytes(buf[8 : 8 + clen])
                del buf[:total]
                req_id = rid
                if rtype == 4:
                    params_raw.extend(payload)
                elif rtype == 5 and clen == 0:
                    seen_stdin_end = True
            params = fcgi_decode_params(bytes(params_raw))
            body = json.dumps({"uds": True, "engine": "unix-fcgi", "pathInfo": params.get("PATH_INFO", "")}).encode("utf-8")
            cgi = b"Status: 200 OK\r\nContent-Type: application/json\r\n\r\n" + body
            end_body = struct.pack("!IB3x", 0, 0)
            self.request.sendall(
                fcgi_pack_record(6, req_id, cgi)
                + fcgi_pack_record(6, req_id, b"")
                + fcgi_pack_record(3, req_id, end_body)
            )

    class ThreadingUnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
        daemon_threads = True

    up_http = ThreadingUnixServer(proxy_sock, UnixHttpHandler)
    up_fcgi = ThreadingUnixServer(fcgi_sock, UnixFcgiHandler)
    t_h = threading.Thread(target=up_http.serve_forever, daemon=True)
    t_f = threading.Thread(target=up_fcgi.serve_forever, daemon=True)
    t_h.start()
    t_f.start()

    http_port = pick_free_port()
    conf = write_test_conf(
        tmp_dir,
        http_port,
        [
            "proxy.enable = 1",
            'proxy.path = "/proxy"',
            f'proxy.backend = "unix:{proxy_sock}"',
            "fastcgi.enable = 1",
            'fastcgi.path = "/fastcgi"',
            f'fastcgi.backend = "unix:{fcgi_sock}"',
        ],
    )
    proc = start_she(conf, http_port, env_overrides={"SHE_AUTH_USER": TEST_USER, "SHE_AUTH_PASS": TEST_PASS})
    auth_hdr = basic_auth_header(TEST_USER, TEST_PASS)

    try:
        # 1. Reverse proxy over Unix domain socket
        c_p, h_p, b_p = raw_http_request(
            http_port,
            f"GET /proxy/uds-check HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {auth_hdr}\r\nConnection: close\r\n\r\n".encode("ascii"),
        )
        assert_eq(c_p, 200, "GET /proxy/uds-check over AF_UNIX returns 200")
        assert_eq(h_p.get("x-proxy-backend", ""), f"unix:{proxy_sock}", "X-Proxy-Backend reports unix: socket")
        jp = json.loads(b_p.decode("utf-8"))
        assert_eq(jp.get("engine"), "unix-http", "proxy UDS upstream echoed response")
        assert "/uds-check" in jp.get("req", ""), "proxy UDS received stripped upstream path"

        # 2. FastCGI 1.0 over Unix domain socket
        c_f, h_f, b_f = raw_http_request(
            http_port,
            f"GET /fastcgi/uds-php HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {auth_hdr}\r\nConnection: close\r\n\r\n".encode("ascii"),
        )
        assert_eq(c_f, 200, "GET /fastcgi/uds-php over AF_UNIX returns 200")
        assert_eq(h_f.get("x-fastcgi-backend", ""), f"unix:{fcgi_sock}", "X-FastCGI-Backend reports unix: socket")
        jf = json.loads(b_f.decode("utf-8"))
        assert_eq(jf.get("engine"), "unix-fcgi", "FastCGI UDS upstream echoed response")
        assert_eq(jf.get("pathInfo"), "/uds-php", "FastCGI UDS received PATH_INFO")
    finally:
        stop_proc(proc)
        up_http.shutdown()
        up_http.server_close()
        up_fcgi.shutdown()
        up_fcgi.server_close()

    print("  [PASS] Unix Domain Socket (AF_UNIX) non-blocking upstreams for mod_proxy & mod_fastcgi")


def test_parser_hardening_options_405_416_and_log_reopen(tmp_dir: str) -> None:
    import signal

    http_port = pick_free_port()
    conf = write_test_conf(tmp_dir, http_port, [])
    proc = start_she(conf, http_port, env_overrides={"SHE_AUTH_USER": TEST_USER, "SHE_AUTH_PASS": TEST_PASS})
    log_path = os.path.join(C_SERVER_DIR, "logs", "access.log")
    rot_path = os.path.join(C_SERVER_DIR, "logs", "access.log.e2e_rot")

    try:
        # 1. Parser hardening: %00 NUL byte, malformed HTTP version, duplicate Host
        c_nul, _, _ = raw_http_request(
            http_port,
            b"GET /index%00.html HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        assert_eq(c_nul, 400, "percent-encoded NUL byte (%00) URI returns 400")

        c_ver, _, _ = raw_http_request(
            http_port,
            b"GET / HTTP/1.1BAD\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        assert_eq(c_ver, 400, "malformed HTTP version suffix returns 400")

        c_dup, _, _ = raw_http_request(
            http_port,
            b"GET / HTTP/1.1\r\nHost: a.local\r\nHost: b.local\r\nConnection: close\r\n\r\n",
        )
        assert_eq(c_dup, 400, "duplicate Host headers return 400")

        # 2. OPTIONS -> 204 No Content with Allow header
        c_opt, h_opt, b_opt = raw_http_request(
            http_port,
            b"OPTIONS /style.css HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        assert_eq(c_opt, 204, "OPTIONS /style.css returns 204 No Content")
        assert_eq(b_opt, b"", "OPTIONS 204 returns empty body")
        assert "GET" in h_opt.get("allow", "") and "OPTIONS" in h_opt.get("allow", ""), "OPTIONS 204 includes Allow header"
        assert_eq(h_opt.get("accept-ranges", ""), "bytes", "OPTIONS 204 includes Accept-Ranges: bytes")

        # 3. 405 Method Not Allowed includes mandatory Allow header
        c_405, h_405, _ = raw_http_request(
            http_port,
            b"DELETE /style.css HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        assert_eq(c_405, 405, "DELETE /style.css returns 405 Method Not Allowed")
        assert "GET" in h_405.get("allow", "") and "HEAD" in h_405.get("allow", ""), "405 includes Allow header"

        # 4. 416 Range Not Satisfiable includes Content-Range: bytes */<size>
        c_base, _, b_base = raw_http_request(
            http_port,
            b"GET /style.css HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        assert_eq(c_base, 200, "baseline GET /style.css returns 200")
        c_416, h_416, b_416 = raw_http_request(
            http_port,
            b"GET /style.css HTTP/1.1\r\nHost: 127.0.0.1\r\nRange: bytes=999999-1000000\r\nConnection: close\r\n\r\n",
        )
        assert_eq(c_416, 416, "out-of-bounds Range returns 416")
        assert_eq(b_416, b"", "416 returns empty body")
        assert_eq(h_416.get("content-range", ""), f"bytes */{len(b_base)}", "416 includes Content-Range: bytes */size")

        # 5. Zero-downtime SIGHUP access.log rotation + quote escaping
        if os.path.exists(rot_path):
            os.unlink(rot_path)
        if os.path.exists(log_path):
            os.rename(log_path, rot_path)
        proc.send_signal(signal.SIGHUP)
        time.sleep(0.25)
        c_log, _, _ = raw_http_request(
            http_port,
            b'GET /style.css HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: e2e-"rot"\r\nConnection: close\r\n\r\n',
        )
        assert_eq(c_log, 200, "request after SIGHUP log rotate returns 200")
        deadline = time.time() + 2.0
        found = False
        while time.time() < deadline:
            if os.path.exists(log_path):
                with open(log_path, "r", encoding="utf-8", errors="replace") as lf:
                    if 'e2e-\\"rot\\"' in lf.read():
                        found = True
                        break
            time.sleep(0.05)
        assert found, "SIGHUP must reopen logs/access.log and escape quotes in User-Agent"
    finally:
        stop_proc(proc)
        if os.path.exists(rot_path):
            os.unlink(rot_path)

    print("  [PASS] Parser hardening (%00/ver/dup-Host), OPTIONS 204, 405 Allow, 416 Content-Range & SIGHUP log reopen")


def test_security_headers_401_hsts_and_vhost_sighup(tmp_dir: str) -> None:
    import signal

    http_port = pick_free_port()
    tls_port = pick_free_port()
    cert_path, key_path = generate_self_signed_cert(tmp_dir)

    hot_dir = os.path.join(tmp_dir, "hot_vhost")
    os.makedirs(hot_dir, exist_ok=True)
    with open(os.path.join(hot_dir, "index.html"), "w", encoding="utf-8") as f:
        f.write("<html><body>Hot Reloaded VHost OK</body></html>\n")

    conf = write_test_conf(
        tmp_dir,
        http_port,
        [
            "ssl.enable = 1",
            f"ssl.tls-port = {tls_port}",
            f'ssl.cert = "{cert_path}"',
            f'ssl.key = "{key_path}"',
            'vhost.map = "docs.local:./www/docs"',
        ],
    )
    proc = start_she(
        conf,
        http_port,
        tls_port=tls_port,
        env_overrides={"SHE_AUTH_USER": TEST_USER, "SHE_AUTH_PASS": TEST_PASS},
    )

    try:
        # 1. Plaintext 401 includes security headers & RFC 7617 charset="UTF-8", omits HSTS
        c_401, h_401, _ = raw_http_request(
            http_port,
            b"GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        assert_eq(c_401, 401, "anonymous GET /metrics returns 401")
        assert_eq(h_401.get("x-content-type-options", ""), "nosniff", "401 includes X-Content-Type-Options: nosniff")
        assert 'charset="UTF-8"' in h_401.get("www-authenticate", ""), "401 WWW-Authenticate includes charset=\"UTF-8\""
        assert "strict-transport-security" not in h_401, "plaintext 401 must omit HSTS"

        # 2. Percent-encoded traversal rejected
        c_trav, _, _ = raw_http_request(
            http_port,
            b"GET /%2e%2e/etc/passwd HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        assert c_trav in (400, 403), f"expected 400/403 for /%2e%2e/etc/passwd, got {c_trav}"

        # 3. Bracketed IPv6 Host header handled cleanly by mod_vhost
        c_v6h, _, _ = raw_http_request(
            http_port,
            f"GET /style.css HTTP/1.1\r\nHost: [::1]:{http_port}\r\nConnection: close\r\n\r\n".encode("ascii"),
        )
        assert_eq(c_v6h, 200, "bracketed IPv6 Host header returns 200")

        # 4. Native TLS emits Strict-Transport-Security on both 200 and 401 responses
        ctx = ssl.create_default_context(cafile=cert_path)
        ctx.set_alpn_protocols(["http/1.1"])
        with socket.create_connection(("127.0.0.1", tls_port), timeout=5) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname="127.0.0.1") as tls_sock:
                tls_sock.sendall(
                    f"GET /style.css HTTP/1.1\r\nHost: 127.0.0.1:{tls_port}\r\nConnection: close\r\n\r\n".encode("ascii")
                )
                c_tls_200, h_tls_200, _ = read_http_response(tls_sock)
        assert_eq(c_tls_200, 200, "HTTPS GET /style.css returns 200")
        assert_eq(
            h_tls_200.get("strict-transport-security", ""),
            "max-age=31536000; includeSubDomains",
            "HTTPS 200 emits RFC 6797 Strict-Transport-Security",
        )

        with socket.create_connection(("127.0.0.1", tls_port), timeout=5) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname="127.0.0.1") as tls_sock:
                tls_sock.sendall(
                    f"GET /metrics HTTP/1.1\r\nHost: 127.0.0.1:{tls_port}\r\nConnection: close\r\n\r\n".encode("ascii")
                )
                c_tls_401, h_tls_401, _ = read_http_response(tls_sock)
        assert_eq(c_tls_401, 401, "HTTPS anonymous GET /metrics returns 401")
        assert_eq(
            h_tls_401.get("strict-transport-security", ""),
            "max-age=31536000; includeSubDomains",
            "HTTPS 401 emits RFC 6797 Strict-Transport-Security",
        )

        # 5. Zero-downtime SIGHUP vhost.map hot reload
        write_test_conf(
            tmp_dir,
            http_port,
            [
                "ssl.enable = 1",
                f"ssl.tls-port = {tls_port}",
                f'ssl.cert = "{cert_path}"',
                f'ssl.key = "{key_path}"',
                f'vhost.map = "docs.local:./www/docs,hot.local:{hot_dir}"',
            ],
        )
        proc.send_signal(signal.SIGHUP)
        auth_hdr = basic_auth_header(TEST_USER, TEST_PASS)
        deadline = time.time() + 3.0
        reloaded = False
        while time.time() < deadline:
            c_hot, _, b_hot = raw_http_request(
                http_port,
                f"GET / HTTP/1.1\r\nHost: hot.local:{http_port}\r\nAuthorization: {auth_hdr}\r\nConnection: close\r\n\r\n".encode(
                    "ascii"
                ),
            )
            if c_hot == 200 and b"Hot Reloaded VHost OK" in b_hot:
                reloaded = True
                break
            time.sleep(0.1)
        assert reloaded, "SIGHUP must hot-reload vhost.map and serve hot.local docroot without restart"
        c_hot_anon, _, _ = raw_http_request(
            http_port,
            f"GET / HTTP/1.1\r\nHost: hot.local:{http_port}\r\nConnection: close\r\n\r\n".encode("ascii"),
        )
        assert_eq(c_hot_anon, 401, "hot-reloaded external vhost enforces fail-closed 401 without auth")
    finally:
        stop_proc(proc)

    print("  [PASS] Security headers on 401 (charset=UTF-8), %2e%2e traversal block, TLS-only HSTS & SIGHUP vhost reload")


def main() -> int:
    parser = argparse.ArgumentParser(description="SHE E2E Security & Protocol Regression Suite")
    parser.add_argument("--studio-url", default="", help="Optional Studio Express URL (e.g. http://127.0.0.1:3000)")
    args = parser.parse_args()

    if not os.path.exists(SHE_BIN):
        print(f"[ERROR] Compiled binary not found at {SHE_BIN}. Run 'make' first.", file=sys.stderr)
        return 1

    print("Running SHE Automated E2E Security, Protocol & TLS Suite...")
    with tempfile.TemporaryDirectory(prefix="she_e2e_") as tmp_dir:
        test_fail_closed_defaults(tmp_dir)
        test_tls_auth_vhost_and_protocol(tmp_dir)
        test_ipv6_dual_stack(tmp_dir)
        test_multi_worker_reuseport(tmp_dir)
        test_reverse_proxy_forwarding(tmp_dir)
        test_websocket_duplex(tmp_dir)
        test_fastcgi_upstream_gateway(tmp_dir)
        test_http2_h2c_and_alpn_tls(tmp_dir)
        test_real_openssl_mtls(tmp_dir)
        test_http2_upstream_proxy_and_fastcgi(tmp_dir)
        test_proxy_chunked_and_keepalive_pool(tmp_dir)
        test_openssl_crl_and_sighup_tls_reload(tmp_dir)
        test_proxy_load_balancing_and_failover(tmp_dir)
        test_etag_304_and_http2_caching(tmp_dir)
        test_fastcgi_load_balancing_and_failover(tmp_dir)
        test_if_range_deflate_qvalue_and_rewrite_query(tmp_dir)
        test_dirlisting_xss_symlink_and_412_preconditions(tmp_dir)
        test_unix_domain_socket_proxy_and_fastcgi(tmp_dir)
        test_parser_hardening_options_405_416_and_log_reopen(tmp_dir)
        test_security_headers_401_hsts_and_vhost_sighup(tmp_dir)
        if args.studio_url:
            test_studio_control_plane(args.studio_url.rstrip("/"))

    print("[PASS] All SHE E2E regression scenarios passed cleanly.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
