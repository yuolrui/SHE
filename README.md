# SHE — Secure HTTP Engine & Control Studio

SHE (Secure HTTP Engine) is a C11 non-blocking HTTP/1.1 engine built around Linux `epoll` and a 10-state connection FSM, paired with a React + Express engineering workbench.

## Architecture Overview

### 1. Core HTTP/1.1 Engine (`c_server/src/`)
- **Core (`core/`)**: Bounded byte buffers (`she_buffer`), zero-copy `sendfile`/memory chunk queues (`she_chunkqueue`), 10-state connection FSM (`she_connection`), multi-worker `SO_REUSEPORT` event loop (`she_server`), and hot-reloadable configuration (`she_config`).
- **Network & Events (`event/`, `net/`)**: Edge-triggered/level `epoll` multiplexer (`she_fdevent`) and non-blocking TCP sockets (`she_net`).
- **HTTP & Security (`http/`, `security/`)**: Strict HTTP/1.1 request parser (`she_http_parser`), MIME mapping (`she_mime`), token-bucket IP rate limiter with bounded LRU/stale eviction, Host header validation, segment-accurate path traversal protection, Transfer-Encoding smuggling rejection, and defensive response headers (`she_security`).
- **Core Engine Plugins**:
  - `mod_auth`: Constant-time HTTP Basic Auth (`CRYPTO_memcmp`), fail-closed when credentials are unset, protecting `/secure/`, `/admin/`, VHost roots mapped to protected paths, and administrative endpoints.
  - `mod_vhost`, `mod_rewrite`, `mod_deflate`, `mod_indexfile`, `mod_dirlisting`, `mod_accesslog`, `mod_status`, `mod_metrics`, `mod_fastcgi`, `mod_proxy`, `mod_websocket`, `mod_ssl`, `mod_http2`.

### 2. Simulated / Conceptual Modules
Additional `mod_*` telemetry/experimental modules in `c_server/src/modules/` implement deterministic in-memory state machines, policy evaluators, and HTTP telemetry JSON endpoints for architectural simulation and chaos unit testing rather than physical hardware offloads (e.g., eBPF/DPDK/QKD/TEE/orbital prototypes). Simulated endpoints explicitly report `"simulated": true` where applicable.

### 3. Studio Control Plane (`server.ts`, `src/`)
- Local Express control plane managing C11 compilation (`make`), child-process lifecycle, HTTP probe proxy, micro-benchmarks, source explorer, and live telemetry.
- Protected by Studio admin passcode authentication (configured via `STUDIO_ADMIN_PASSCODE` or one-time UI setup) and runtime-only credentials (`SHE_AUTH_USER` / `SHE_AUTH_PASS`).

## Quick Start

### Build & Run C11 Engine
```bash
cd c_server
make clean && make -j4
make test
make asan
SHE_AUTH_USER="admin" SHE_AUTH_PASS="change-me" ./she -c she.conf -p 8899 -d ./www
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
```
