#!/usr/bin/env python3
"""
SHE (Secure HTTP Engine) End-to-End Security, Protocol & TLS Regression Suite.
Runs isolated ephemeral ./she processes on high loopback ports and cleans up
all child processes and temporary artifacts deterministically.
"""

import argparse
import base64
import concurrent.futures
import json
import os
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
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
        "security.rate-limit-rate",
        "security.rate-limit-burst",
    )
    for line in lines:
        stripped = line.strip()
        if any(stripped.startswith(p) for p in skip_prefixes):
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


def test_multi_worker_reuseport(tmp_dir: str) -> None:
    mw_port = pick_free_port()
    conf = write_test_conf(tmp_dir, mw_port, [])
    access_log = os.path.join(C_SERVER_DIR, "logs", "access.log")
    before_size = os.path.getsize(access_log) if os.path.exists(access_log) else 0

    env = os.environ.copy()
    env.pop("SHE_AUTH_USER", None)
    env.pop("SHE_AUTH_PASS", None)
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
            codes = list(pool.map(hit, range(12)))
        assert all(c == 200 for c in codes), f"expected all 200 across SO_REUSEPORT workers, got {codes}"

        # SIGHUP forwarded by master -> workers remain healthy
        proc.send_signal(signal.SIGHUP)
        time.sleep(0.15)
        assert_eq(hit(99), 200, "multi-worker request succeeds after master SIGHUP forward")

        # Verify atomic O_APPEND CLF access log lines (no interleaved lines across workers)
        if os.path.exists(access_log):
            with open(access_log, "r", encoding="utf-8", errors="replace") as lf:
                lf.seek(before_size)
                new_lines = [ln for ln in lf.read().splitlines() if "mw_probe=" in ln]
            assert len(new_lines) >= 12, f"expected >=12 mw_probe access log lines, got {len(new_lines)}"
            for ln in new_lines:
                assert ln.startswith("127.0.0.1 - - ["), f"corrupted CLF line: {ln!r}"
                assert '"GET /index.html?mw_probe=' in ln, f"interleaved CLF line: {ln!r}"

        proc.terminate()
        stdout_txt, stderr_txt = proc.communicate(timeout=4)
        assert_eq(proc.returncode, 0, f"multi-worker master exited cleanly (stderr={stderr_txt!r})")
        assert "launched 3 SO_REUSEPORT workers" in stdout_txt, "master launched 3 SO_REUSEPORT workers"
        assert stdout_txt.count("SO_REUSEPORT listener ready.") == 3, "all 3 workers initialized listeners"
        assert stdout_txt.count("Drained cleanly") == 3, "all 3 workers drained cleanly on SIGTERM"
    finally:
        stop_proc(proc)
    print("  [PASS] Multi-worker SO_REUSEPORT pool (3 workers), SIGHUP reload & atomic CLF access log")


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
        if args.studio_url:
            test_studio_control_plane(args.studio_url.rstrip("/"))

    print("[PASS] All SHE E2E regression scenarios passed cleanly.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
