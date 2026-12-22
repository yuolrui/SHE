# SHE — Secure HTTP Engine & Control Studio

SHE (Secure HTTP Engine) is a C11 non-blocking HTTP/1.1 engine built around Linux `epoll` and a 10-state connection FSM, paired with a React + Express engineering workbench.

## Architecture Overview

### 1. Core HTTP/1.1 Engine (`c_server/src/`)
- **Core (`core/`)**: Bounded byte buffers (`she_buffer`), zero-copy `sendfile`/memory chunk queues (`she_chunkqueue`), 10-state connection FSM (`she_connection`, including canonical `realpath()` docroot symlink confinement, RFC 9110 `If-Match` / `If-Unmodified-Since` -> `412 Precondition Failed`, `ETag` / `If-None-Match` / `If-Modified-Since` -> `304 Not Modified` with `Vary: Accept-Encoding`, and `If-Range` conditional partial content), pre-forked multi-worker `SO_REUSEPORT` supervisor with `mmap` `<stdatomic.h>` shared cluster telemetry & unexpected crash auto-respawn + `epoll` event loop (`main.c`, `she_server`), and `SIGHUP` hot-reloadable configuration (`she_config`).
- **Network & Events (`event/`, `net/`)**: Edge-triggered/level `epoll` multiplexer (`she_fdevent`) and non-blocking IPv4/IPv6 dual-stack TCP sockets (`she_net`, supporting `::` dual-stack binding and `::ffff:` IPv4-mapped address normalization).
- **HTTP & Security (`http/`, `security/`)**: Strict HTTP/1.1 request parser (`she_http_parser`, bounds-safe `memchr()`, `%00`/control-character URI rejection, exact HTTP version delimiter enforcement, duplicate `Host` rejection per RFC 9112 §3.2, and comma-separated `Connection` token parsing), MIME mapping (`she_mime`), token-bucket IP rate limiter with bounded LRU/stale eviction, Host header validation (including `allowed_host_suffix` exact/subdomain boundary checks with optional `:port` and bracketed IPv6 `[host]:port`), single-pass percent-decoded path traversal protection (blocking `%2e%2e`, `%2f`, `%5c`, and encoded `%00`/`%0d`/`%0a` injection in query/fragment tails), Transfer-Encoding smuggling rejection, and defensive response headers (`she_security`, emitting RFC 6797 `Strict-Transport-Security` strictly over TLS). Static responses handle `OPTIONS` (`204 No Content` + `Allow`), emit `Allow: GET, HEAD, OPTIONS` on `405`, and emit `Content-Range: bytes */<size>` on `416`.
- **Core Engine Plugins**:
  - `mod_auth` & `mod_mtls`: Constant-time HTTP Basic Auth (`CRYPTO_memcmp`), fail-closed when credentials (`SHE_AUTH_USER` / `SHE_AUTH_PASS`) are unset, with optional OpenSSL Mutual TLS client-certificate authentication (`auth.mtls-allow = 1`, strictly over native verified TLS connections and fail-closed `0` by default). Emits RFC 7617 `charset="UTF-8"` on `WWW-Authenticate` and applies `she_security_append_headers()` (including TLS-only HSTS) on `401 Unauthorized` responses. Protects `/secure/`, `/admin/`, `/private/`, VHost docroots via `realpath()` canonicalization (plus outside-docroot rejection and explicit `:auth` / `:protected` / `:public` tags in `vhost.map`), `/proxy/`, `/upstream/`, `/fastcgi/`, all `/*-status`, `/metrics`, `/metrics-json`, `/server-status`, and module action endpoints—backed by a default-deny dispatch guard in `she_plugin.c` keeping only `/cloud-mesh/healthz`, `/cloud-mesh/readyz`, and `/.well-known/acme-challenge/` public. `mod_mtls` tracks verified/rejected handshakes, Subject DN, SHA-256 fingerprint, and SPIFFE SAN URI (`/mtls-status`).
  - **Transport, mTLS, CRL & Read Timeouts**: By default port `8899` serves plaintext HTTP/1.1 and prior-knowledge HTTP/2 (`h2c`, `ssl.enable = 0`, `/ssl-status` reports `"listener_tls": false`). Enable native OpenSSL TLS 1.2/1.3 termination either by configuring `ssl.enable = 1`, `ssl.tls-port`, `ssl.cert`, and `ssl.key` (or CLI `-S <tls_port>`)—running dual HTTP + HTTPS `epoll` listeners with non-blocking `SSL_accept`/`SSL_read`/`SSL_write` and ALPN `h2, http/1.1` negotiation—or by deploying behind the included Caddy HTTPS reverse proxy (`c_server/deploy/Caddyfile`). Configure `ssl.client-ca`, `ssl.crl-file` (OpenSSL `X509_V_FLAG_CRL_CHECK` revocation enforcement), `ssl.verify-client` (`0=off`, `1=optional`, `2=require`), and `ssl.require-spiffe-prefix` for real OpenSSL X.509 CA + CRL + SPIFFE SAN verification. `SIGHUP` atomically builds and swaps a new `SSL_CTX` (rolling back cleanly on invalid certs/CA/CRL with zero downtime). Slowloris and trickle header attacks are bounded by `server.read-timeout` (`-r`, default `10s`, returning `408 Request Timeout`) for HTTP/1.1 connections while exempting active multiplexed HTTP/2 sessions (`con->is_http2`) and upgraded WebSockets (`con->is_websocket`).
  - `mod_accesslog`: Atomic `O_APPEND` Combined Log Format access logging with backslash/quote escaping, accurate protocol version tagging (`HTTP/2.0` / `HTTP/1.1` / `HTTP/1.0`), and zero-downtime `SIGHUP` log file descriptor reopening (`she_accesslog_reopen()`) for `logrotate` so multi-worker `SO_REUSEPORT` processes never interleave or drop rotated log lines.
  - `mod_proxy`: Asynchronous `epoll`-driven reverse proxy supporting both HTTP/1.1 and multiplexed HTTP/2 (`h2c` & TLS ALPN `h2`) streams, forwarding `/proxy/*` and `/upstream/*` to single or comma-separated `proxy.backend` targets (TCP IPv4/IPv6 or Unix Domain Sockets `unix:/path.sock`) with Round-Robin load balancing, passive circuit-breaker cooldown (`proxy.fail-cooldown`, default `10s`), half-open recovery, automatic in-flight failover for idempotent `GET`/`HEAD` requests, winning `X-Proxy-Backend` header, bounded HTTP/1.1 upstream Keep-Alive idle connection pool (`proxy.pool-size`, default `16`, with `MSG_PEEK` liveness check and single idempotent `GET`/`HEAD` retry on stale sockets), strict RFC 9112 §7.1 `Transfer-Encoding: chunked` decoding into exact `Content-Length` bodies (ensuring RFC 9113 HTTP/2 compatibility), `Content-Length` / H2 `DATA` request body streaming (4 MiB limit / `413 Payload Too Large`), `X-Forwarded-*` headers, spoof-resistant `X-SSL-Client-*` mTLS identity headers (stripping untrusted client-supplied headers), engine Basic Auth header stripping, per-backend `/proxy-status?json=1` telemetry, and `502 Bad Gateway` / `504 Gateway Timeout` stream handling.
  - `mod_fastcgi`: Non-blocking `epoll`-driven FastCGI 1.0 TCP & Unix Domain Socket (`unix:/path.sock`) responder gateway supporting both HTTP/1.1 and multiplexed HTTP/2 (`h2c` & TLS ALPN `h2`, propagating `SERVER_PROTOCOL=HTTP/2.0`, `HTTPS=on`, and `SSL_CLIENT_*` mTLS variables) forwarding `/fastcgi/*` to single or comma-separated `fastcgi.backend` targets (512B, with optional `fastcgi://`/`tcp://` prefix and `/path` stripping) using Round-Robin load balancing, passive circuit-breaker cooldown (`fastcgi.fail-cooldown`, default `10s`), half-open recovery, automatic in-flight failover for idempotent `GET`/`HEAD` requests, winning `X-FastCGI-Backend` header, and per-backend `/fastcgi-status?json=1` telemetry (falling back to local diagnostics when no upstream is configured). Encodes `FCGI_BEGIN_REQUEST` + `FCGI_PARAMS` CGI environment variables (stripping `HTTP_AUTHORIZATION` credentials) + `FCGI_STDIN` request bodies (4 MiB limit / `413 Payload Too Large`), parses streamed `FCGI_STDOUT`/`FCGI_STDERR`/`FCGI_END_REQUEST` CGI headers and bodies, and handles upstream `502`/`504` errors cleanly without tearing down multiplexed HTTP/2 connections.
  - `mod_http2`: RFC 9113 binary framing & RFC 7541 HPACK engine supporting both plaintext prior-knowledge `h2c` (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`) and native OpenSSL TLS ALPN `h2`. Implements `SETTINGS` handshake + ACK (`SETTINGS_INITIAL_WINDOW_SIZE`), `PING` ACK, `WINDOW_UPDATE` connection/stream send-window tracking (with `FLOW_CONTROL_ERROR` `GOAWAY` enforcement), `PRIORITY`, `RST_STREAM`, `GOAWAY`, `HEADERS`/`DATA`/`CONTINUATION` stream reassembly, full HPACK static/FIFO-dynamic/Huffman header decoding, RFC 7541 Appendix A static-table name-indexed response header encoding, full per-stream dispatch through `she_security`, `mod_auth`, synchronous & async epoll plugins (`mod_proxy`, `mod_fastcgi`), and static docroot serving, plus `/h2-status` telemetry.
  - `mod_websocket`: Full-duplex RFC 6455 WebSocket upgrade and binary frame engine (`/ws`, `/websocket`) supporting both `ws://` and native OpenSSL `wss://`, client-mask validation & unmasking, 7-bit / 126 / 127 extended payload lengths, Text/Binary echo, Ping/Pong heartbeats, Close (`1000`/`1002`/`1009`) handshakes, and HTTP Slowloris read-timeout immunity once upgraded.
  - `mod_vhost` (bracketed IPv6 `[host]:port` stripping & zero-downtime `SIGHUP` `vhost.map` hot reload), `mod_rewrite` (`rewrite.enable` guard, `SIGHUP` rule auto-resync, redirect query-string preservation & HTML-escaped body links), `mod_deflate` (RFC 9110 `Accept-Encoding` `q`-value & wildcard `*` negotiation), `mod_indexfile`, `mod_dirlisting` (HTML-escaped, URI-encoded, sorted, dotfiles hidden, docroot-confined & security headers), `mod_status`, `mod_metrics`, `mod_ssl`.

### 2. Simulated / Conceptual Modules
Additional `mod_*` telemetry/experimental modules in `c_server/src/modules/` implement deterministic in-memory state machines, policy evaluators, and HTTP telemetry JSON endpoints for architectural simulation and chaos unit testing rather than physical hardware offloads (e.g., eBPF/DPDK/QKD/TEE/orbital prototypes). Simulated endpoints explicitly report `"simulated": true` where applicable.

### 3. Studio Control Plane (`server.ts`, `src/`)
- Express control plane managing C11 compilation (`make`), child-process lifecycle (with clean `SIGTERM`/`SIGINT`/`exit` teardown), HTTP probe proxy, micro-benchmarks, and auto-scanned source (`scanCSourceFiles()`) and registered plugin (`scanRegisteredPlugins()`) manifests.
- Protected by Studio admin passcode authentication (`STUDIO_ADMIN_PASSCODE`, or localhost-only loopback setup with a 12-character minimum passcode and per-IP brute-force rate limiting). Unauthenticated `GET /api/c-server/status` exposes only non-sensitive runtime status fields and omits `pid`, `docRoot`, and process logs.
- Telemetry Dashboard authenticates protected `8899` metrics/status queries via server-side `SHE_AUTH_*` injection (`useServerAuth: true`) or session-only JS-memory credentials, displays live native TLS vs. proxy state (`/ssl-status`), and uses paced batching to avoid triggering the C11 token-bucket rate limiter.

## Quick Start

### Build & Run C11 Engine
```bash
cd c_server
make clean && make -j4
make test
make asan
make e2e
SHE_AUTH_USER="admin" SHE_AUTH_PASS="change-me" ./she -c she.conf -p 8899 -d ./www
# Multi-worker SO_REUSEPORT pool + optional native OpenSSL HTTPS listener:
# SHE_AUTH_USER="admin" SHE_AUTH_PASS="change-me" ./she -c she.conf -p 8899 -S 8443 -w 4
```

### Run Web Workbench
```bash
npm install
npm run dev
```

### Docker
```bash
cd c_server
docker compose up --build
# Optional Caddy automatic HTTPS reverse proxy profile:
# docker compose --profile https up --build
```
