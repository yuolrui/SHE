# SHE — Secure HTTP Engine & Control Studio

SHE (Secure HTTP Engine) is a C11 non-blocking HTTP/1.1 engine built around Linux `epoll` and a 10-state connection FSM, paired with a React + Express engineering workbench.

## Architecture Overview

### 1. Core HTTP/1.1 Engine (`c_server/src/`)
- **Core (`core/`)**: Bounded byte buffers (`she_buffer`), zero-copy `sendfile`/memory chunk queues (`she_chunkqueue`), 10-state connection FSM (`she_connection`), pre-forked multi-worker `SO_REUSEPORT` supervisor with `mmap` `<stdatomic.h>` shared cluster telemetry & unexpected crash auto-respawn + `epoll` event loop (`main.c`, `she_server`), and `SIGHUP` hot-reloadable configuration (`she_config`).
- **Network & Events (`event/`, `net/`)**: Edge-triggered/level `epoll` multiplexer (`she_fdevent`) and non-blocking IPv4/IPv6 dual-stack TCP sockets (`she_net`, supporting `::` dual-stack binding and `::ffff:` IPv4-mapped address normalization).
- **HTTP & Security (`http/`, `security/`)**: Strict HTTP/1.1 request parser (`she_http_parser`), MIME mapping (`she_mime`), token-bucket IP rate limiter with bounded LRU/stale eviction, Host header validation, segment-accurate path traversal protection, Transfer-Encoding smuggling rejection, and defensive response headers (`she_security`).
- **Core Engine Plugins**:
  - `mod_auth`: Constant-time HTTP Basic Auth (`CRYPTO_memcmp`), fail-closed when credentials (`SHE_AUTH_USER` / `SHE_AUTH_PASS`) are unset. Protects `/secure/`, `/admin/`, `/private/`, VHost docroots via `realpath()` canonicalization (plus outside-docroot rejection and explicit `:auth` / `:protected` / `:public` tags in `vhost.map`), all `/*-status`, `/metrics`, `/metrics-json`, `/server-status`, and module action endpoints—backed by a default-deny dispatch guard in `she_plugin.c` keeping only `/cloud-mesh/healthz`, `/cloud-mesh/readyz`, and `/.well-known/acme-challenge/` public.
  - **Transport & Read Timeouts**: By default port `8899` serves plaintext HTTP/1.1 (`ssl.enable = 0`, `/ssl-status` reports `"listener_tls": false`). Enable native OpenSSL TLS 1.2/1.3 termination either by configuring `ssl.enable = 1`, `ssl.tls-port`, `ssl.cert`, and `ssl.key` (or CLI `-S <tls_port>`)—running dual HTTP + HTTPS `epoll` listeners with non-blocking `SSL_accept`/`SSL_read`/`SSL_write` and ALPN `http/1.1`—or by deploying behind the included Caddy HTTPS reverse proxy (`c_server/deploy/Caddyfile`). Slowloris and trickle header attacks are bounded by `server.read-timeout` (`-r`, default `10s`), returning `408 Request Timeout`.
  - `mod_accesslog`: Atomic `O_APPEND` CLF access logging with control-character sanitization so multi-worker `SO_REUSEPORT` processes never interleave log lines.
  - `mod_proxy`: Asynchronous `epoll`-driven HTTP/1.1 reverse proxy forwarding `/proxy/*` and `/upstream/*` to `proxy.backend` with `Content-Length` request body streaming (4 MiB limit / `413 Payload Too Large`), `X-Forwarded-*` headers, engine Basic Auth header stripping, `/proxy-status` telemetry, and `502 Bad Gateway` / `504 Gateway Timeout` handling.
  - `mod_websocket`: Full-duplex RFC 6455 WebSocket upgrade and binary frame engine (`/ws`, `/websocket`) supporting both `ws://` and native OpenSSL `wss://`, client-mask validation & unmasking, 7-bit / 126 / 127 extended payload lengths, Text/Binary echo, Ping/Pong heartbeats, Close (`1000`/`1002`/`1009`) handshakes, and HTTP Slowloris read-timeout immunity once upgraded.
  - `mod_vhost`, `mod_rewrite`, `mod_deflate`, `mod_indexfile`, `mod_dirlisting`, `mod_status`, `mod_metrics`, `mod_fastcgi`, `mod_ssl`, `mod_http2`.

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
