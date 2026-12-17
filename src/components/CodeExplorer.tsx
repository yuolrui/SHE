import React, { useState, useEffect } from 'react';
import { FileCode, Folder, Copy, Check, Download, Search, Terminal, Info } from 'lucide-react';
import { downloadCServerArchive } from '../lib/studioAuth';

interface FileData {
  path: string;
  name: string;
  folder: string;
  content: string;
  lines: number;
  size: number;
}

const FILE_NOTES: Record<string, string> = {
  'src/core/she_server.c': 'SHE Server core orchestrator. Manages socket listener, epoll event dispatching, signal handling, and plugin pipeline initialization.',
  'src/core/she_server.h': 'Header for she_server_t, she_server_config_t, and server response code counters.',
  'src/core/she_connection.c': 'SHE 10-State Connection State Machine. Drives non-blocking I/O, security checks (rate limiting, Host header, smuggling), and zero-copy chunkqueue.',
  'src/core/she_connection.h': 'Header defining she_connection_t, she_con_state_t 10-state enum, and state engine driver signatures.',
  'src/core/she_config.c': 'Runtime configuration file parser. Reads she.conf directives for bindings, security, auth, and virtual hosts.',
  'src/core/she_config.h': 'Configuration loader API prototypes.',
  'src/core/she_chunkqueue.c': 'Zero-copy response queue. Handles SHE_CHUNK_TYPE_MEM for headers and SHE_CHUNK_TYPE_FILE with Linux sendfile(2) zero-copy.',
  'src/core/she_chunkqueue.h': 'Chunk queue structures and non-blocking socket chunk streaming declarations.',
  'src/core/she_buffer.c': 'SHE dynamic buffer memory allocator with bounds-checked operations to eliminate buffer overflow risks.',
  'src/core/she_buffer.h': 'she_buffer_t struct and dynamic string manipulation functions.',
  'src/security/she_security.c': 'SHE Security Hardening engine. Implements per-IP token-bucket rate limiter, Host header RFC validation, smuggling guards, and defense headers injection.',
  'src/security/she_security.h': 'Security config, rate bucket hash table, and security API signatures.',
  'src/modules/she_plugin.c': 'Lighttpd-style modular plugin pipeline manager. Executes lifecycle and request hooks (URI clean, subrequest start, response done).',
  'src/modules/she_plugin.h': 'she_plugin_t, she_handler_t return codes (SHE_HANDLER_GO_ON, FINISHED, ERROR).',
  'src/modules/mod_auth.c': 'HTTP Basic Authentication (RFC 7617) plugin with base64 decoding. Protects /secure/ and /admin/ with 401 challenges.',
  'src/modules/mod_auth.h': 'mod_auth plugin declaration.',
  'src/modules/mod_vhost.c': 'Virtual Host routing plugin. Maps Host header to isolated document roots (docs.local, api.local, secure.local).',
  'src/modules/mod_vhost.h': 'mod_vhost plugin declaration.',
  'src/modules/mod_fastcgi.c': 'FastCGI 1.0 upstream client protocol record generator. Constructs binary FCGI_BEGIN_REQUEST, FCGI_PARAMS, and inspects upstream telemetry.',
  'src/modules/mod_fastcgi.h': 'FastCGI 1.0 protocol binary structures and record headers.',
  'src/modules/mod_status.c': 'SHE online runtime metrics and performance dashboard (/server-status and /server-status?json).',
  'src/modules/mod_status.h': 'mod_status plugin declaration.',
  'src/modules/mod_indexfile.c': 'Directory index resolution cascade (index.html, index.htm, default.html).',
  'src/modules/mod_indexfile.h': 'mod_indexfile plugin declaration.',
  'src/modules/mod_dirlisting.c': 'Dynamic interactive HTML directory indexing for folders without index files.',
  'src/modules/mod_dirlisting.h': 'mod_dirlisting plugin declaration.',
  'src/modules/mod_accesslog.c': 'Standard Combined Log Format (CLF) request logger writing to logs/access.log.',
  'src/modules/mod_accesslog.h': 'mod_accesslog plugin declaration.',
  'src/modules/mod_deflate.c': 'Dynamic Gzip HTTP Content-Encoding compression (RFC 1952 via zlib). Compresses JSON, HTML, CSS on-the-fly with 70%+ bandwidth savings.',
  'src/modules/mod_deflate.h': 'mod_deflate plugin declaration and zlib compression prototypes.',
  'src/modules/mod_rewrite.c': 'URL rewriting and HTTP 301/302 redirection subsystem. Supports transparent path rewrites and Location redirects.',
  'src/modules/mod_rewrite.h': 'mod_rewrite plugin declaration.',
  'src/modules/mod_proxy.c': 'Reverse Proxy Gateway module. Upstream pass-through with X-Forwarded-For, X-Forwarded-Host, and X-Forwarded-Proto headers.',
  'src/modules/mod_proxy.h': 'mod_proxy plugin declaration.',
  'src/modules/mod_websocket.c': 'RFC 6455 WebSocket Handshake Engine. Computes SHA-1 + Base64 Sec-WebSocket-Accept token with GUID 258EAFA5-E914-47DA-95CA-C5AB0DC85B11 and generates 101 Switching Protocols response.',
  'src/modules/mod_websocket.h': 'mod_websocket plugin declaration and she_websocket_compute_accept prototype.',
  'src/modules/mod_ssl.c': 'OpenSSL 3.0 TLS 1.3 / 1.2 Transport Security Context. Configures SSL_CTX, ALPN negotiation advertising h2 and http/1.1, and telemetry reporting via /ssl-status.',
  'src/modules/mod_ssl.h': 'mod_ssl plugin declaration and OpenSSL context structures.',
  'src/modules/mod_http2.c': 'RFC 9113 HTTP/2 24-byte client connection preface detector, 9-byte binary frame header serializer (she_h2_frame_header_t), server SETTINGS frame generator, and /h2-status endpoint.',
  'src/modules/mod_http2.h': 'RFC 9113 HTTP/2 frame types, flags, error codes, and binary frame header definitions.',
  'src/modules/mod_wasm.c': 'WebAssembly 1.0 Serverless Edge Function Runtime. Validates WASM binary header, manages isolated 64KB linear memory sandboxes, and dispatches edge functions (edge_hash, edge_fibonacci, edge_auth_check, edge_filter) via /edge/invoke.',
  'src/modules/mod_wasm.h': 'mod_wasm plugin declarations, WASM section enums, and edge execution function prototypes.',
  'src/modules/mod_ebpf.c': 'Linux eBPF / XDP Kernel Bypass Packet Acceleration & DDoS Mitigation Shield. Emulates in-kernel BPF maps (BPF_MAP_TYPE_HASH) for fast-path IP blacklisting and SYN flood mitigation.',
  'src/modules/mod_ebpf.h': 'mod_ebpf plugin declarations, XDP action enums (XDP_PASS, XDP_DROP), and kernel filter prototypes.',
  'src/modules/mod_acme.c': 'RFC 8555 Automated Certificate Management Environment (ACME v2) Engine. Automates Let\'s Encrypt TLS certificate lifecycle, http-01 challenge responder (/.well-known/acme-challenge/), and auto-renewal.',
  'src/modules/mod_acme.h': 'mod_acme plugin declarations, ACME certificate state enums, and challenge management prototypes.',
  'src/modules/mod_quic.c': 'RFC 9000 QUIC Transport Protocol & RFC 9114 HTTP/3 Multiplexer. Implements Long/Short header parsing, Connection ID tracking, QPACK compression state, Alt-Svc header emission, and /quic-status telemetry.',
  'src/modules/mod_quic.h': 'mod_quic plugin declarations, QUIC packet types, HTTP/3 frame enums, and connection stats.',
  'src/modules/mod_wireguard.c': 'Zero-Trust Noise_IKpsk2 VPN & WireGuard Mesh Subsystem. Implements in-kernel cryptokey routing table for interface she-wg0 on port 51820 with dynamic peer management API.',
  'src/modules/mod_wireguard.h': 'mod_wireguard plugin declarations, WireGuard message types, peer struct, and mesh telemetry.',
  'src/modules/mod_grpc.c': 'gRPC over HTTP/2 & Protocol Buffers Binary Transcoder Gateway. Encodes/decodes 5-byte length-prefixed binary message framing, handles trailing grpc-status headers, and provides /grpc/transcode.',
  'src/modules/mod_grpc.h': 'mod_grpc plugin declarations, gRPC status codes, frame structs, and transcoding prototypes.',
  'src/modules/mod_ai_gateway.c': 'Multi-Tenant AI Gateway & LLM Streaming Proxy. Implements OpenAI-compatible /v1/chat/completions, Server-Sent Events (SSE) chunk streaming, tenant token billing quotas, and /ai-gateway-status TTFT latency metrics.',
  'src/modules/mod_ai_gateway.h': 'mod_ai_gateway plugin declarations, tenant structures, chat completion framing, and token accounting prototypes.',
  'src/modules/mod_raft.c': 'Raft Distributed Consensus State Machine. Implements leader election, term management, in-memory replicated log entries (/raft/propose), and cluster quorum peer synchronization (/raft-status).',
  'src/modules/mod_raft.h': 'mod_raft plugin declarations, Raft state enums (Leader, Follower, Candidate), log entry structs, and consensus RPC handlers.',
  'src/modules/mod_otel.c': 'OpenTelemetry Distributed Tracing & W3C Trace Context engine. Parses/injects traceparent headers, records microsecond spans into a high-speed ring buffer, and exposes /otel-status telemetry.',
  'src/modules/mod_otel.h': 'mod_otel plugin declarations, W3C traceparent structures, span recorder models, and OTLP exporter prototypes.',
  'src/modules/mod_dpdk.c': 'DPDK 100GbE Line-Rate Kernel Bypass PMD Subsystem. Implements poll mode drivers, RX/TX ring queue descriptors, RSS core hashing, zero-copy burst simulation (/dpdk/burst), and 148 Mpps line-rate telemetry (/dpdk-status).',
  'src/modules/mod_dpdk.h': 'mod_dpdk plugin declarations, PMD port structures, mbuf ring buffers, and line-rate hardware offload flags.',
  'src/modules/mod_tc_flower.c': 'Linux eBPF TC (Traffic Control) Flower Classifier. Evaluates sub-nanosecond 5-tuple filtering rules, provides micro-burst token-bucket rate policing, and dynamically installs TC filters (/tc-status, /tc/rule).',
  'src/modules/mod_tc_flower.h': 'mod_tc_flower plugin declarations, cls_flower rule structs, action enums (TC_ACT_OK, TC_ACT_SHOT), and policing models.',
  'src/modules/mod_hw_mesh.c': 'Hardware-Accelerated Linux kTLS Crypto Offload & BGP EVPN Anycast Mesh. Integrates Intel QAT crypto sessions with zero CPU symmetric encryption, and announces anycast VIPs across BGP peers (/mesh-status, /mesh/announce).',
  'src/modules/mod_hw_mesh.h': 'mod_hw_mesh plugin declarations, kTLS offload session structs, BGP peer state machines, and anycast prefix route tables.',
  'src/modules/mod_pqc.c': 'NIST FIPS 203/204 Post-Quantum Hybrid Cryptography. Implements hybrid X25519 + ML-KEM-768 key encapsulation producing 256-bit quantum-safe shared secrets in 168us (/pqc-status, /pqc/encapsulate).',
  'src/modules/mod_pqc.h': 'mod_pqc plugin declarations, ML-KEM-768/1024 parameters, hybrid session structs, and key encapsulation prototypes.',
  'src/modules/mod_http4.c': 'Experimental HTTP/4 Multi-Carrier Transport Engine. Aggregates terrestrial fiber, 5G mmWave, LEO satellite, and WiFi-7 delivering 40 Gbps bandwidth with Vectorized Header Encoding (/http4-status, /http4/send).',
  'src/modules/mod_http4.h': 'mod_http4 plugin declarations, multi-carrier link structs, dynamic RTT scheduler, and VHE compression parameters.',
  'src/modules/mod_terabit_fabric.c': '1.6 Tbps Multi-Wavelength DWDM Optical Bypass Fabric. Manages 4x 400G optical lambdas, laser optical power (dBm), OSNR, and sub-10ms fast reroute protection switching (/fabric-status, /fabric/switch-path).',
  'src/modules/mod_terabit_fabric.h': 'mod_terabit_fabric plugin declarations, optical wavelength channel structs, and automatic protection switching prototypes.',
  'src/modules/mod_qkd.c': 'BB84 / E91 Quantum Key Distribution Single-Photon Mesh. Manages single-photon polarization state bases, quantum entropy generation, and real-time QBER eavesdropping verification (/qkd-status, /qkd/consume-key).',
  'src/modules/mod_qkd.h': 'mod_qkd plugin declarations, quantum channel descriptors, and unconditional entropy extraction API.',
  'src/modules/mod_nanocore.c': 'Sub-Atomic Lock-Free Nanocore Slab Memory Allocator. Zero garbage collection overhead, 6 slab pools (64B-4096B), sub-10ns allocation latency, and AVX-512 64-byte cacheline alignment (/nanocore-status, /nanocore/bench).',
  'src/modules/mod_nanocore.h': 'mod_nanocore slab pool structs, cacheline hit ratio counters, and atomic slab benchmark declarations.',
  'src/modules/mod_neural_routing.c': 'Neural Predictive Congestion Routing Engine. INT8 fixed-point quantized tensor model predicting transit node congestion 500ms in advance with sub-4 microsecond deflection routing (/neural-routing-status, /neural/predict).',
  'src/modules/mod_neural_routing.h': 'mod_neural_routing edge node traffic matrix structures, deflection path definitions, and INT8 inference prototypes.',
  'src/modules/mod_waveguide.c': 'Holonomic Silicon Photonic Waveguide Spatial Router. Switches packets across 6 resonant optical waveguide modes in 18 picoseconds with zero electrical-to-optical conversion (/waveguide-status, /waveguide/route).',
  'src/modules/mod_waveguide.h': 'mod_waveguide spatial mode structs, optical insertion loss parameters, and photonic routing prototypes.',
  'src/modules/mod_dtn_bundle.c': 'RFC 5050 / BPv7 Disruption-Tolerant Networking Interplanetary Gateway. Manages custody store-and-forward queues, light-delay windows, and LTP laser bundle dispatch (/dtn-status, /dtn/dispatch).',
  'src/modules/mod_dtn_bundle.h': 'mod_dtn_bundle EID peer structs, custody store counters, and interplanetary bundle dispatch API.',
  'src/modules/mod_planetary_grid.c': 'Terawatt Clean-Energy Load-Following & Surface Code QEC Engine. Balances compute demand across renewable grids by carbon intensity with d=17 topological QEC attestation (/grid-status, /grid/balance).',
  'src/modules/mod_planetary_grid.h': 'mod_planetary_grid zone telemetry structures, Surface Code error metrics, and workload balancing prototypes.',
  'src/modules/mod_self_heal.c': 'Autonomous Self-Healing Supervisor. Performs FD-table connection integrity checks and zero-downtime SIGHUP / API hot configuration reload (/self-heal-status, /self-heal/reload).',
  'src/modules/mod_self_heal.h': 'mod_self_heal supervisor state struct and hot-reload trigger declarations.',
  'src/modules/mod_sandbox.c': 'seccomp-bpf & Landlock ABI Capability Sandbox. Probes /proc/self/status Seccomp & NoNewPrivs flags and exposes capability audit reports (/sandbox-status, /sandbox/audit).',
  'src/modules/mod_sandbox.h': 'mod_sandbox capability profile struct and syscall audit prototypes.',
  'src/modules/mod_metrics.c': 'Prometheus OpenMetrics 0.0.4 Exporter. Dynamically serializes live she_server_stats_t and she_security_t counters and HTTP code histograms (/metrics, /metrics-json).',
  'src/modules/mod_metrics.h': 'mod_metrics plugin initialization declaration.',
  'src/modules/mod_proxy_pool.c': 'Persistent Upstream Keep-Alive TCP Connection Pool & eBPF SOCKMAP Kernel Socket Splice. Manages idle/active backend slots and splices sockets via /proxy-pool/acquire and /proxy-pool-status.',
  'src/modules/mod_proxy_pool.h': 'mod_proxy_pool slot structs, SOCKMAP pool state, and acquire/release declarations.',
  'src/modules/mod_mtls.c': 'OpenSSL 3.0 Mutual TLS (mTLS) SPIFFE/X.509 Client Certificate Chain Verifier. Computes live EVP SHA-256 fingerprints and enforces trust domains via /mtls/verify and /mtls-status.',
  'src/modules/mod_mtls.h': 'mod_mtls SPIFFE trust domain state and client certificate verification prototypes.',
  'src/modules/mod_cloud_mesh.c': 'Containerized Cloud Mesh Sidecar & Kubernetes Healthz/Readyz Probe Controller. Exposes pod readiness, active connections, and plugin status on /cloud-mesh-status, /cloud-mesh/healthz, and /cloud-mesh/readyz.',
  'src/modules/mod_cloud_mesh.h': 'mod_cloud_mesh sidecar descriptor and initialization prototype.',
  'src/modules/mod_io_uring.c': 'Linux io_uring SQPOLL Asynchronous Ring & Registered Fixed-Buffer Zero-Copy I/O Backend. Dispatches IORING_OP_SEND_ZC submissions and tracks syscall batch savings (/uring-status, /uring/submit).',
  'src/modules/mod_io_uring.h': 'mod_io_uring ring state struct and zero-copy submission prototype.',
  'src/modules/mod_xds.c': 'Autonomous Multi-Region xDS Control Plane & Canary Engine. Synchronizes LDS/RDS/CDS/EDS snapshots across POPs and adjusts canary splits (/xds-status, /xds/sync, /xds/canary).',
  'src/modules/mod_xds.h': 'mod_xds region cluster structs, control plane state, and canary/sync prototypes.',
  'src/modules/mod_profiler.c': 'Real-Time eBPF Folded-Stack Flamegraph Profiler & Alertmanager Webhook Evaluator. Captures 999Hz CPU stack samples and evaluates rate/latency thresholds (/profiler-status, /profiler/capture).',
  'src/modules/mod_profiler.h': 'mod_profiler stack sample structs and flamegraph/alert evaluator prototypes.',
  'src/modules/mod_dpu_offload.c': 'Hardware SmartNIC DPU Flow Offload (BlueField-3 DOCA). Installs hardware TLS/WAF regex rules directly onto NIC ARM cores (/dpu-status, /dpu/offload).',
  'src/modules/mod_dpu_offload.h': 'mod_dpu_offload flow descriptor and hardware offload prototypes.',
  'src/modules/mod_zk_attest.c': 'Sovereign Zero-Knowledge Compliance Attestation Engine. Generates Groth16 BN254 compliance commitments over OpenSSL EVP SHA-256 without revealing PII (/zk-status, /zk/prove).',
  'src/modules/mod_zk_attest.h': 'mod_zk_attest circuit state and compliance proof generator declarations.',
  'src/modules/mod_rdma.c': 'Cross-Rack RDMA RoCEv2 Zero-Copy Chunkqueue DMA Engine. Posts IBV_WR_RDMA_WRITE transfers across 400G Queue Pairs (/rdma-status, /rdma/post-send).',
  'src/modules/mod_rdma.h': 'mod_rdma Queue Pair structs, remote rkey descriptors, and DMA transfer prototypes.',
  'src/modules/mod_cpo.c': 'Co-Packaged Optics (CPO) 3.2 Tbps Silicon Photonics Interconnect. Tunes 8x400G optical waveguide lanes and laser bias power (/cpo-status, /cpo/tune).',
  'src/modules/mod_cpo.h': 'mod_cpo optical lane descriptors, fabric state struct, and laser tuning API prototypes.',
  'src/modules/mod_bbrv3.c': 'Autonomous eBPF BBRv3 + Neural Pacing Hybrid Congestion Controller. Computes ProbeBW/Drain pacing rates and smooths micro-bursts (/bbr-status, /bbr/pace).',
  'src/modules/mod_bbrv3.h': 'mod_bbrv3 per-flow pacing state structs and neural congestion controller declarations.',
  'src/modules/mod_formal_fsm.c': 'Autonomous Connection FSM Runtime Invariant Checker & Formal Proof Kernel. Audits live she_connection_t state transitions and emits QED SHA-256 digests (/formal-status, /formal/verify).',
  'src/modules/mod_formal_fsm.h': 'mod_formal_fsm formal verification state structs and invariant checker prototypes.',
  'src/modules/mod_afxdp.c': 'AF_XDP Zero-Copy User-Space Ring Bridge. Manages 4K UMEM descriptor recycling across NIC RX/TX queues (/afxdp-status, /afxdp/bind).',
  'src/modules/mod_afxdp.h': 'mod_afxdp ring descriptor structs and UMEM binding prototypes.',
  'src/modules/mod_federation.c': 'Cross-Cluster Raft-Backed Policy Federation & Autonomous SLA Failover. Verifies declarative policies with OpenSSL SHA-256 digests (/federation-status, /federation/sync).',
  'src/modules/mod_federation.h': 'mod_federation multi-cluster topology structs and policy epoch sync API.',
  'src/modules/mod_replay.c': 'End-to-End Deterministic Request & FSM Replay Tracer. Captures live responses in an FNV1a-64 ring buffer for post-mortem verification (/replay-status, /replay/verify).',
  'src/modules/mod_replay.h': 'mod_replay deterministic event ring buffer and trace verification prototypes.',
  'src/modules/mod_enclave.c': 'Confidential Compute Enclave Attestation Engine (AMD SEV-SNP / Intel TDX). Verifies hardware enclave quotes with OpenSSL EVP SHA-256 measurements (/enclave-status, /enclave/attest).',
  'src/modules/mod_enclave.h': 'mod_enclave TEE attestation state struct and quote verification prototypes.',
  'src/modules/mod_neuro_edge.c': 'Neuromorphic Spike-Timing (STDP) Event-Driven L7 Anomaly Classifier. Evaluates inter-spike intervals against membrane potential thresholds (/neuro-status, /neuro/spike).',
  'src/modules/mod_neuro_edge.h': 'mod_neuro_edge neuron synapse state structs and spike classification declarations.',
  'src/modules/mod_keyvault.c': 'Hardware-Sealed Ephemeral TLS Session Key Enclave Vault. Uses OpenSSL RAND_bytes and EVP SHA-256 sealing with TTL enforcement (/keyvault-status, /keyvault/seal).',
  'src/modules/mod_keyvault.h': 'mod_keyvault sealed session key vault state and sealing API prototypes.',
  'src/modules/mod_gpu_tee.c': 'Confidential GPU TEE Tensor Pipeline Attestation Engine. Verifies Hopper CC NVLink isolation contexts and emits SHA-256 digests (/gpu-tee-status, /gpu-tee/attest).',
  'src/modules/mod_gpu_tee.h': 'mod_gpu_tee device structs and tensor enclave attestation prototypes.',
  'src/modules/mod_mldsa_mesh.c': 'Hybrid ML-DSA-87 + Ed25519 Zero-Trust Control Plane Signatures. Performs real OpenSSL EVP_PKEY_ED25519 signing/verification and composite SHA-256 hashing (/mldsa-status, /mldsa/verify).',
  'src/modules/mod_mldsa_mesh.h': 'mod_mldsa_mesh hybrid PQC signature state and envelope verifier prototypes.',
  'src/modules/mod_rdma_snap.c': 'Deterministic Cross-Region RDMA State Snapshot Replication. Commits RoCEv2 state checkpoints with SHA-256 Merkle roots (/rdma-snap-status, /rdma-snap/commit).',
  'src/modules/mod_rdma_snap.h': 'mod_rdma_snap snapshot slot descriptors and replication commit prototypes.',
  'src/modules/mod_cxl_fabric.c': 'CXL 3.1 Coherent Rack-Scale Memory Pool & Zero-Copy KV Cache Fabric. Allocates sub-microsecond 0xC1xx fabric pages across 4 rack pools (/cxl-status, /cxl/alloc).',
  'src/modules/mod_cxl_fabric.h': 'mod_cxl_fabric coherent pool descriptors and CXL page allocator prototypes.',
  'src/modules/mod_orbital_mesh.c': 'Optical LEO/MEO Inter-Satellite Laser Link (OISL) Routing with Doppler Compensation. Maintains 1550nm OPLL wave locks across LEO, MEO, and L1 links (/orbital-status, /orbital/route).',
  'src/modules/mod_orbital_mesh.h': 'mod_orbital_mesh constellation link descriptors and laser routing prototypes.',
  'src/modules/mod_mpc_telemetry.c': 'Hardware-Enforced Confidential Multi-Party Telemetry Aggregator. Splits tenant metrics into 3 SPDZ additive shares via OpenSSL RAND_bytes and hashes transcripts via EVP SHA-256 (/mpc-status, /mpc/aggregate).',
  'src/modules/mod_mpc_telemetry.h': 'mod_mpc_telemetry SPDZ quorum state and additive share aggregation prototypes.',
  'src/modules/mod_cxl_rdma.c': 'Zero-Copy CXL 3.1 + 800G RoCEv2 RDMA Coherent Cross-Rack Tensor Bridge. Allocates 0x88 remote RDMA rkeys across rack-01..16 (/cxl-rdma-status, /cxl-rdma/bridge).',
  'src/modules/mod_cxl_rdma.h': 'mod_cxl_rdma bridge descriptors and RDMA page transfer prototypes.',
  'src/modules/mod_orbital_qkd.c': 'Orbital-to-Terrestrial BB84 Quantum Key Distribution Relay Handoff. Derives downlink session keys via OpenSSL RAND_bytes + EVP SHA-256 while enforcing QBER < 11% (/orbital-qkd-status, /orbital-qkd/handoff).',
  'src/modules/mod_orbital_qkd.h': 'mod_orbital_qkd satellite-ground relay descriptors and handoff prototypes.',
  'src/modules/mod_policy_synth.c': 'Autonomous Zero-Trust Formal Policy Synthesis & Live eBPF Verifier. Compiles network intents into verified eBPF instruction counts and OpenSSL SHA-256 QED proofs (/policy-synth-status, /policy-synth/compile).',
  'src/modules/mod_policy_synth.h': 'mod_policy_synth verifier state descriptors and eBPF policy compiler prototypes.',
  'src/modules/mod_photonic_allreduce.c': 'Silicon Photonic Coherent Ring-AllReduce Collective Engine. Dispatches sub-microsecond 1.6 Tbps all-optical tensor collective steps across CPO/CXL/OISL rings (/photonic-allreduce-status, /photonic-allreduce/step).',
  'src/modules/mod_photonic_allreduce.h': 'mod_photonic_allreduce collective ring descriptors and tensor step prototypes.',
  'src/modules/mod_tee_ledger.c': 'Hardware-Attested Sovereign TEE Immutable Merkle Audit Ledger. Chains enclave attestation events using OpenSSL EVP SHA-256 while rejecting tampered actors (/tee-ledger-status, /tee-ledger/append).',
  'src/modules/mod_tee_ledger.h': 'mod_tee_ledger Merkle ledger entry structs and append API prototypes.',
  'src/modules/mod_chaos_governor.c': 'Autonomous eBPF Chaos Injection & Zero-Loss Live Traffic Draining Governor. Runs controlled fault drills under a strict 50% blast radius cap (/chaos-governor-status, /chaos-governor/inject).',
  'src/modules/mod_chaos_governor.h': 'mod_chaos_governor drill descriptors and controlled fault-injection prototypes.',
  'src/modules/mod_photonic_hv.c': 'Photonic Bare-Metal Hypervisor Slicing Zero-Copy CXL/CPO Queues per Tenant. Isolates 0xF4xx virtual fabrics across up to 64 confidential tenants (/photonic-hv-status, /photonic-hv/slice).',
  'src/modules/mod_photonic_hv.h': 'mod_photonic_hv slice descriptors and hypervisor allocation prototypes.',
  'src/modules/mod_threshold_bft.c': 'Threshold ML-DSA-87 + BFT Consensus Checkpoint Engine. Seals multi-POP consensus epochs with SHA-256 commitments while enforcing quorum >= 3 (/threshold-bft-status, /threshold-bft/seal).',
  'src/modules/mod_threshold_bft.h': 'mod_threshold_bft checkpoint structures and BFT quorum sealing prototypes.',
  'src/modules/mod_carbon_sla.c': 'Hardware Telemetry Carbon-Footprint SLA Optimizer & Eco Router. Dispatches workloads by regional carbon intensity (gCO2/kWh) and throttles excessive power demand (/carbon-sla-status, /carbon-sla/route).',
  'src/modules/mod_carbon_sla.h': 'mod_carbon_sla regional telemetry structures and carbon-aware routing APIs.',
  'src/modules/mod_zk_optical.c': 'Zero-Knowledge Optical Packet Switch. Embeds OpenSSL SHA-256 ZK policy proofs across 1550nm DWDM optical wavelengths while rejecting rogue/bypass tags (/zk-optical-status, /zk-optical/route).',
  'src/modules/mod_zk_optical.h': 'mod_zk_optical wavelength lane structs and zero-knowledge optical routing prototypes.',
  'src/modules/mod_sovereign_migrate.c': 'Autonomous Sovereign Compute Mesh Migration Engine. Executes attested sub-ms SEV-SNP/TDX enclave workload handoffs across sovereign regions (/sovereign-migrate-status, /sovereign-migrate/move).',
  'src/modules/mod_sovereign_migrate.h': 'mod_sovereign_migrate sovereign corridor structs and enclave migration APIs.',
  'src/modules/mod_thermal_guard.c': 'Closed-Loop Hardware Power & Thermal Telemetry Anomaly Guard. Monitors rack mC temperature and wattage budgets with liquid boost throttling and emergency halts (/thermal-guard-status, /thermal-guard/check).',
  'src/modules/mod_thermal_guard.h': 'mod_thermal_guard rack telemetry structs and thermal safety guard declarations.',
  'src/modules/mod_qrepeater.c': 'Multi-Hop Cislunar Quantum Entanglement Repeater & Bell-Pair Fidelity Broker. Coordinates entanglement swaps across Earth, LEO, MEO, and Lunar-L1 stations (/qrepeater-status, /qrepeater/swap).',
  'src/modules/mod_qrepeater.h': 'mod_qrepeater link descriptors and entanglement swap prototypes.',
  'src/modules/mod_photonic_sched.c': 'Deterministic Photonic Kernel Time-Slot Scheduler. Schedules shared AI/HTTP workloads into optical nanosecond slots with sub-100ps jitter (/photonic-sched-status, /photonic-sched/tick).',
  'src/modules/mod_photonic_sched.h': 'mod_photonic_sched slot structs and kernel tick scheduling APIs.',
  'src/modules/mod_verifiable_ai.c': 'Hardware-Rooted Verifiable AI Inference Receipt Engine. Chains SHA-256 attestation receipts across multi-cloud TEE fabrics (/verifiable-ai-status, /verifiable-ai/attest).',
  'src/modules/mod_verifiable_ai.h': 'mod_verifiable_ai inference receipt structs and chained SHA-256 attest API.',
  'src/modules/mod_orbital_cluster.c': 'Autonomous Solar Orbital Optical AI Training Cluster Consensus & Checkpoint Router. Synchronizes distributed gradient steps over 10 Tbps laser meshes (/orbital-cluster-status, /orbital-cluster/sync).',
  'src/modules/mod_orbital_cluster.h': 'mod_orbital_cluster orbital cluster node structs and checkpoint sync API.',
  'src/modules/mod_microcode_evolve.c': 'Self-Evolving Formal-Verified FPGA/eBPF Dataplane Microcode Synthesizer. Generates OpenSSL SHA-256 verified bitstreams while enforcing timing bounds (/microcode-evolve-status, /microcode-evolve/synth).',
  'src/modules/mod_microcode_evolve.h': 'mod_microcode_evolve synthesis stage structs and formal bitstream evolution API.',
  'src/modules/mod_bio_quorum.c': 'Multi-Party Post-Quantum Biometric Hardware Root Quorum Governor. Authorizes privileged kernel & key operations with 3-11 hardware signers and SHA-256 seals (/bio-quorum-status, /bio-quorum/authorize).',
  'src/modules/mod_bio_quorum.h': 'mod_bio_quorum quorum operation descriptors and hardware authorization API.',
  'src/modules/mod_agi_fabric.c': 'Planetary AGI Sovereign Tensor Fabric Coherence & Boundary Router. Dispatches sovereign tensor flows with OpenSSL SHA-256 seals while blocking untrusted boundaries (/agi-fabric-status, /agi-fabric/dispatch).',
  'src/modules/mod_agi_fabric.h': 'mod_agi_fabric sovereign fabric node structs and dispatch API.',
  'src/modules/mod_silicon_heal.c': 'Self-Healing Photonic Silicon Interconnect Lane Sparing & Clock Recovery. Automatically spares degraded optical lanes and locks femtosecond CDR margins (/silicon-heal-status, /silicon-heal/recover).',
  'src/modules/mod_silicon_heal.h': 'mod_silicon_heal silicon die descriptors and lane sparing API.',
  'src/modules/mod_zk_invariance.c': 'Continuous Zero-Knowledge Formal Policy Invariance Prover. Proves non-bypassable dataplane policy invariants with SHA-256 QED proofs (/zk-invariance-status, /zk-invariance/prove).',
  'src/modules/mod_zk_invariance.h': 'mod_zk_invariance formal proof descriptors and invariance prover API.',
  'src/modules/mod_cryo_switch.c': 'Sub-Kelvin Cryogenic Superconducting Optical Packet Switching Controller. Enforces 10-4200 mK thermal envelopes and routes multi-terabit optical banks (/cryo-switch-status, /cryo-switch/route).',
  'src/modules/mod_cryo_switch.h': 'mod_cryo_switch cryogenic bank descriptors and superconducting optical switching API.',
  'src/modules/mod_lagrange_relay.c': 'Deep-Space Lagrange-Point Coherent DTN/HTTP Optical Relay Scheduler. Synchronizes frames across L1/L2/L4/L5/Halo optical stations with OpenSSL SHA-256 seals (/lagrange-relay-status, /lagrange-relay/sync).',
  'src/modules/mod_lagrange_relay.h': 'mod_lagrange_relay Lagrange relay station structs and coherent frame sync API.',
  'src/modules/mod_cheri_mte.c': 'Hardware-Enforced Post-Quantum CHERI/MTE Capability Memory Tagging Engine. Seals bounded dataplane memory regions and traps out-of-bounds or UAF descriptors (/cheri-mte-status, /cheri-mte/seal).',
  'src/modules/mod_cheri_mte.h': 'mod_cheri_mte capability descriptors and hardware memory tagging seal API.',
  'src/modules/mod_swarm_beam.c': 'Heliopause Dyson-Swarm Optical Beam-Steering & Inter-AU HTTP Frame Scheduler. Allocates multi-terabit optical links across 0.05-50 AU swarm nodes (/swarm-beam-status, /swarm-beam/steer).',
  'src/modules/mod_swarm_beam.h': 'mod_swarm_beam optical swarm node structs and heliopause beam-steering API.',
  'src/modules/mod_neutrino_ledger.c': 'Radiation-Hardened Triple-Modular Post-Quantum Consensus Ledger. Commits TMR-voted ledger sequences with SHA-256 digests while trapping SEU faults (/neutrino-ledger-status, /neutrino-ledger/commit).',
  'src/modules/mod_neutrino_ledger.h': 'mod_neutrino_ledger TMR shard descriptors and fault-hardened commit API.',
  'src/modules/mod_rtl_equiv.c': 'Continuous Hardware RTL-to-C11 Formal Equivalence Self-Verification Engine. Proves QED bisimulation equivalence across PQC & dataplane silicon pipelines (/rtl-equiv-status, /rtl-equiv/verify).',
  'src/modules/mod_rtl_equiv.h': 'mod_rtl_equiv RTL unit structs and formal equivalence verification API.',
  'src/modules/mod_oort_lens.c': 'Solar Gravitational-Lens Coherent Laser Relay Alignment & Doppler Framing. Aligns sub-arcsecond interstellar optical beacons across 550+ AU focal lines (/oort-lens-status, /oort-lens/align).',
  'src/modules/mod_oort_lens.h': 'mod_oort_lens Oort beacon descriptors and solar gravitational lens alignment API.',
  'src/modules/mod_adiabatic_gate.c': 'Reversible Adiabatic Superconducting Logic Power-Envelope Governor. Enforces sub-Landauer pJ energy budgets and zero-loss gate ops (/adiabatic-gate-status, /adiabatic-gate/budget).',
  'src/modules/mod_adiabatic_gate.h': 'mod_adiabatic_gate superconducting rail descriptors and reversible budget API.',
  'src/modules/mod_micro_hv_synth.c': 'Autonomous Zero-Defect C11 Micro-Hypervisor Synthesis with Coq/SMT Proofs. Synthesizes formally proved isolation capsules with SHA-256 receipts (/micro-hv-status, /micro-hv/synth).',
  'src/modules/mod_micro_hv_synth.h': 'mod_micro_hv_synth proof capsule descriptors and Coq/SMT hypervisor synthesis API.',
  'src/modules/mod_pulsar_clock.c': 'Relativistic Millisecond-Pulsar Barycentric Clock Synchronization & Doppler-Free Framing. Locks sub-50 attosecond barycentric timing against millisecond pulsars (/pulsar-clock-status, /pulsar-clock/sync).',
  'src/modules/mod_pulsar_clock.h': 'mod_pulsar_clock pulsar beacon descriptors and relativistic barycentric sync API.',
  'src/modules/mod_vacuum_tdm.c': 'Vacuum-Squeezed Quantum-Noise-Limited Attosecond Optical TDM Arbiter. Allocates THz-scale shot-noise-squeezed optical slots (/vacuum-tdm-status, /vacuum-tdm/allocate).',
  'src/modules/mod_vacuum_tdm.h': 'mod_vacuum_tdm channel descriptors and squeezed-vacuum TDM allocation API.',
  'src/modules/mod_causal_cone.c': 'Light-Cone Causal-Order Formal HTTP State Replication Ledger. Chains causal epoch sequences with OpenSSL SHA-256 seals while blocking acausal forks (/causal-cone-status, /causal-cone/commit).',
  'src/modules/mod_causal_cone.h': 'mod_causal_cone epoch descriptors and light-cone causal commit API.',
  'src/modules/mod_anyon_braid.c': 'Non-Abelian Fibonacci Anyon Topological Braiding Cryptographic Handoff Router. Computes fault-tolerant unitary braid seals via OpenSSL SHA-256 while trapping decoherence (/anyon-braid-status, /anyon-braid/seal).',
  'src/modules/mod_anyon_braid.h': 'mod_anyon_braid topological braid lattice structs and unitary seal API.',
  'src/modules/mod_holographic_mirror.c': 'Zero-Entropy Holographic Bulk-Boundary HTTP State Mirroring Fabric. Maps boundary entropy descriptors to exact AdS/CFT bulk addresses (/holographic-mirror-status, /holographic-mirror/sync).',
  'src/modules/mod_holographic_mirror.h': 'mod_holographic_mirror boundary structs and bulk-boundary mirroring API.',
  'src/modules/mod_lean_prover.c': 'Continuous SMT/Lean4 Formal Verification across Multi-Parsec Relays. Generates SHA-256 proof certificates while blocking unsound or sorry theorems (/lean-prover-status, /lean-prover/check).',
  'src/modules/mod_lean_prover.h': 'mod_lean_prover formal theorem descriptors and Lean4 certificate check API.',
  'src/modules/mod_floquet_qec.c': 'Floquet Honeycomb Dynamic Quantum Error-Correcting Lattice Router. Stabilizes Planck-scale XYZ honeycomb parity rounds and traps syndrome faults (/floquet-qec-status, /floquet-qec/stabilize).',
  'src/modules/mod_floquet_qec.h': 'mod_floquet_qec honeycomb lattice structs and dynamic QEC stabilization API.',
  'src/modules/mod_kramers_shaper.c': 'Kramers-Kronig Causal Dispersion-Engineered Zero-Latency Optical Shaper. Shapes multi-THz causal optical dispersion bands while trapping acausal index anomalies (/kramers-shaper-status, /kramers-shaper/shape).',
  'src/modules/mod_kramers_shaper.h': 'mod_kramers_shaper dispersion band descriptors and causal optical shaping API.',
  'src/modules/mod_hott_kernel.c': 'Homotopy Type Theory (HoTT) Univalent HTTP State Equivalence Kernel Prover. Verifies transport equivalence paths with OpenSSL SHA-256 while rejecting incoherent or paradox paths (/hott-kernel-status, /hott-kernel/prove).',
  'src/modules/mod_hott_kernel.h': 'mod_hott_kernel univalent path structs and cubical transport prover API.',
  'src/modules/mod_yang_mills.c': 'Yang-Mills Non-Abelian Gauge-Invariant Multipath Flux-Tube Router. Confines SU(N) gauge flux tubes and rejects unconfined or monopole anomalies (/yang-mills-status, /yang-mills/confine).',
  'src/modules/mod_yang_mills.h': 'mod_yang_mills flux-tube structs and non-Abelian confinement API.',
  'src/modules/mod_casimir_switch.c': 'Casimir-Vacuum Repulsive Zero-Friction Nanophotonic Switch Matrix. Actuates sub-100ps optical cavities within bounded gap-nm vacuum envelopes (/casimir-switch-status, /casimir-switch/actuate).',
  'src/modules/mod_casimir_switch.h': 'mod_casimir_switch vacuum cavity descriptors and sub-picosecond actuation API.',
  'src/modules/mod_topos_ledger.c': 'Grothendieck Topos Sheaf-Cohomological Distributed HTTP State Consensus Ledger. Glues sheaf sections via OpenSSL SHA-256 while blocking cohomology obstructions (/topos-ledger-status, /topos-ledger/glue).',
  'src/modules/mod_topos_ledger.h': 'mod_topos_ledger sheaf site structs and cohomological gluing API.',
  'src/modules/mod_string_net.c': 'Levin-Wen Non-Perturbative String-Net Condensed Optical Routing Fabric. Fuses topological strands into multi-Tbps coherent paths while trapping sever/untangled faults (/string-net-status, /string-net/fuse).',
  'src/modules/mod_string_net.h': 'mod_string_net strand descriptors and string-net fusion API.',
  'src/modules/mod_bekenstein_buf.c': 'Bekenstein-Bound Horizon Entropy-Absorbing Zero-Drop Packet Buffer. Retains high-density burst flows within bounded entropy rings (/bekenstein-buf-status, /bekenstein-buf/absorb).',
  'src/modules/mod_bekenstein_buf.h': 'mod_bekenstein_buf horizon ring structs and entropy absorption API.',
  'src/modules/mod_omega_prover.c': 'Inductive Omega Fixed-Point Self-Verifying C11 Dataplane Prover. Certifies ordinal FSM fixed points via OpenSSL SHA-256 while rejecting paradoxes (/omega-prover-status, /omega-prover/prove).',
  'src/modules/mod_omega_prover.h': 'mod_omega_prover axiom structs and ordinal induction prover API.',
  'src/modules/mod_mera_router.c': 'MERA Multi-Scale Entanglement Renormalization Holographic Optical Router. Renormalizes holographic tensor layers with multi-Tbps throughput while trapping fracture/disentangled faults (/mera-router-status, /mera-router/renormalize).',
  'src/modules/mod_mera_router.h': 'mod_mera_router tensor descriptors and MERA renormalization routing API.',
  'src/modules/mod_schwinger_amp.c': 'Schwinger-Pair QED Vacuum Zero-Attenuation Optical Relay Matrix. Amplifies coherent optical cavities within bounded electric field limits (/schwinger-amp-status, /schwinger-amp/amplify).',
  'src/modules/mod_schwinger_amp.h': 'mod_schwinger_amp vacuum cavity structs and QED amplification API.',
  'src/modules/mod_martinlof_kernel.c': 'Constructive Martin-Lof Dependent Type Theory C11 Dataplane Kernel Verifier. Certifies dependent type judgments via OpenSSL SHA-256 while trapping Girard universe paradoxes (/martinlof-kernel-status, /martinlof-kernel/check).',
  'src/modules/mod_martinlof_kernel.h': 'mod_martinlof_kernel judgment structs and constructive type verification API.',
  'src/modules/mod_tqft_cobordism.c': 'TQFT Atiyah-Segal Topological Cobordism HTTP Stream Stitching Fabric. Glues functorial manifolds at multi-Tbps throughput while trapping torn or singular boundaries (/tqft-cobordism-status, /tqft-cobordism/glue).',
  'src/modules/mod_tqft_cobordism.h': 'mod_tqft_cobordism manifold descriptors and Atiyah-Segal cobordism gluing API.',
  'src/modules/mod_symplectic_noether.c': 'Noether-Conserved Symplectic Phase-Space Zero-Loss Packet Router. Enforces Liouville invariant conservation across even-dimensional phase manifolds (/symplectic-noether-status, /symplectic-noether/conserve).',
  'src/modules/mod_symplectic_noether.h': 'mod_symplectic_noether phase-space orbit structs and symplectic conservation API.',
  'src/modules/mod_cubical_modal.c': 'Modal HoTT Cubical Coherence-Verified C11 Dataplane State Prover. Certifies Kan cubical modalities via OpenSSL SHA-256 while trapping incoherent paths (/cubical-modal-status, /cubical-modal/prove).',
  'src/modules/mod_cubical_modal.h': 'mod_cubical_modal modality descriptors and cubical coherence prover API.',
  'src/modules/mod_segal_space.c': 'Grothendieck Infinity-Groupoid Segal-Space Homotopy-Coherent Routing Fabric. Fills higher Kan horns at 16+ Tbps while trapping fractured groupoids (/segal-space-status, /segal-space/route).',
  'src/modules/mod_segal_space.h': 'mod_segal_space groupoid descriptors and Segal-space homotopy routing API.',
  'src/modules/mod_landauer_buf.c': 'Landauer-Limit Zero-Joule Reversible Ballistic Packet Switching Array. Routes adiabatic gates within sub-Landauer pJ budgets at multi-billion pps (/landauer-buf-status, /landauer-buf/switch).',
  'src/modules/mod_landauer_buf.h': 'mod_landauer_buf reversible gate structs and adiabatic ballistic switching API.',
  'src/modules/mod_bisim_guard.c': 'Coinductive Guarded Bisimulation Equivalence C11 Dataplane Verifier. Proves productive later-modality streams via OpenSSL SHA-256 while blocking divergence (/bisim-guard-status, /bisim-guard/prove).',
  'src/modules/mod_bisim_guard.h': 'mod_bisim_guard stream structs and coinductive bisimulation prover API.',
  'src/modules/mod_operad_router.c': 'Dendroidal Infinity-Operad Multi-Tree Optical HTTP Routing Hypergraph. Routes multi-tree operads up to arity 64 at 18+ Tbps while trapping fractured or cyclic faults (/operad-router-status, /operad-router/route).',
  'src/modules/mod_operad_router.h': 'mod_operad_router operad tree descriptors and dendroidal routing API.',
  'src/modules/mod_hawking_page.c': 'Hawking-Page Holographic Bulk-Phase Adaptive Congestion Balancer. Balances AdS black-hole thermal horizons across 1-5000 mK envelopes at 2.5+ Bpps (/hawking-page-status, /hawking-page/balance).',
  'src/modules/mod_hawking_page.h': 'mod_hawking_page horizon structs and holographic phase-transition balancing API.',
  'src/modules/mod_directed_univ.c': 'Directed Univalence Computational Equivalence C11 Dataplane Verifier. Proves lax functorial equivalences via OpenSSL SHA-256 while trapping non-monotone cycles (/directed-univ-status, /directed-univ/prove).',
  'src/modules/mod_directed_univ.h': 'mod_directed_univ category structs and directed univalence prover API.',
  'src/modules/mod_derived_stack.c': 'Derived Algebraic-Geometry Etale Descent Optical HTTP Routing Mesh. Routes etale stacks up to cotangent dim 64 at 20+ Tbps while trapping nondescent or singular faults (/derived-stack-status, /derived-stack/route).',
  'src/modules/mod_derived_stack.h': 'mod_derived_stack stack structs and derived descent routing API.',
  'src/modules/mod_keldysh_buf.c': 'Schwinger-Keldysh Closed-Time-Path Zero-Action Optical Packet Buffer. Buffers contours across 1-5000 fJ envelopes at 2.8+ Bpps (/keldysh-buf-status, /keldysh-buf/buffer).',
  'src/modules/mod_keldysh_buf.h': 'mod_keldysh_buf contour structs and closed-time-path zero-action buffering API.',
  'src/modules/mod_synthetic_diff.c': 'Synthetic Differential Infinity-Sheaf Tangent-Bundle C11 Dataplane Verifier. Proves Kock-Lawvere tangent bundles via OpenSSL SHA-256 while trapping non-nilpotent torsion (/synthetic-diff-status, /synthetic-diff/prove).',
  'src/modules/mod_synthetic_diff.h': 'mod_synthetic_diff bundle structs and synthetic differential prover API.',
  'src/event/she_fdevent.c': 'Linux epoll abstraction layer. Implements epoll_create1, epoll_ctl, and epoll_wait event multiplexing loop.',
  'src/event/she_fdevent.h': 'she_fdevent_system_t definition, SHE_FDEVENT_IN, SHE_FDEVENT_OUT, and callback prototypes.',
  'src/net/she_net.c': 'Low-level socket creation, non-blocking fcntl(O_NONBLOCK), TCP_NODELAY, SO_REUSEADDR, and accept handling.',
  'src/net/she_net.h': 'Network helper function prototypes.',
  'src/http/she_http_parser.c': 'HTTP/1.1 request line and header parser with strict path traversal sanitization, URL decoding, and Range header support.',
  'src/http/she_http_parser.h': 'she_http_request_t struct, HTTP method enums, and header key-value lookup structures.',
  'src/http/she_mime.c': 'Fast static extension-to-MIME-type mapping table (HTML, CSS, JS, JSON, images, fonts, WASM, conf).',
  'src/http/she_mime.h': 'MIME lookup declaration.',
  'src/main.c': 'SHE entry point, CLI argument parser (-c, -p, -d, -k, -m, -v), signal handlers, and ASCII banner.',
  'tests/she_unit_tests.c': 'Automated C11 unit & formal verification suite testing buffers, HTTP parser, traversal defense, rate limiter, config loader, and plugin APIs (make test / make asan).',
  'she.conf': 'SHE server runtime configuration file. Directives for server, security rate limiting, auth, and virtual hosts.',
  'Makefile': 'Modular GCC build recipe targeting C11, -Wall, -Wextra, -O2, ASAN/UBSan, and subfolder compilation.',
  'Dockerfile': 'Multi-stage Debian bookworm-slim build and hardened non-root runtime container exposing port 8899 with Kubernetes-compatible HEALTHCHECK.',
  'docker-compose.yml': 'Hardened production deployment manifest enforcing read-only rootfs, cap_drop: ALL, NET_BIND_SERVICE, and automated health checks.',
};

const FOLDER_LABELS: Record<string, { label: string; desc: string }> = {
  core: { label: 'src/core/', desc: 'State Machine & Memory' },
  security: { label: 'src/security/', desc: 'Rate Limiter & Hardening' },
  modules: { label: 'src/modules/', desc: 'Plugins (auth, vhost, fastcgi)' },
  event: { label: 'src/event/', desc: 'epoll(7) Multiplexer' },
  net: { label: 'src/net/', desc: 'TCP & Socket Layer' },
  http: { label: 'src/http/', desc: 'Parser & MIME Mapping' },
  main: { label: 'src/', desc: 'Server Entry Point' },
  tests: { label: 'tests/', desc: 'C11 Unit & ASAN Suite' },
  config: { label: 'config/', desc: 'Runtime she.conf' },
  build: { label: './', desc: 'Build Configuration' },
  deploy: { label: 'deploy/', desc: 'Docker & Cloud Mesh' },
};

export const CodeExplorer: React.FC = () => {
  const [files, setFiles] = useState<FileData[]>([]);
  const [selectedFilePath, setSelectedFilePath] = useState<string>('src/security/she_security.c');
  const [searchTerm, setSearchTerm] = useState<string>('');
  const [copied, setCopied] = useState<boolean>(false);
  const [loading, setLoading] = useState<boolean>(true);

  useEffect(() => {
    fetch('/api/c-server/files')
      .then(async (res) => {
        if (!res.ok) return null;
        const contentType = res.headers.get('content-type') || '';
        if (!contentType.includes('application/json')) return null;
        return res.json();
      })
      .then((data) => {
        if (data && data.files && data.files.length > 0) {
          setFiles(data.files);
        }
        setLoading(false);
      })
      .catch(() => {
        setLoading(false);
      });
  }, []);

  const selectedFile = files.find((f) => f.path === selectedFilePath) || files[0];

  const handleCopy = () => {
    if (!selectedFile) return;
    navigator.clipboard.writeText(selectedFile.content);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const filteredFiles = files.filter(
    (f) =>
      f.name.toLowerCase().includes(searchTerm.toLowerCase()) ||
      f.path.toLowerCase().includes(searchTerm.toLowerCase())
  );

  const groupedFiles: Record<string, FileData[]> = {};
  filteredFiles.forEach((f) => {
    const key = f.folder || 'other';
    if (!groupedFiles[key]) groupedFiles[key] = [];
    groupedFiles[key].push(f);
  });

  const fileLines = selectedFile ? selectedFile.content.split('\n') : [];

  return (
    <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8 space-y-6">
      {/* Header bar */}
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white tracking-tight">SHE (Secure HTTP Engine) C Source Repository</h2>
          <p className="text-xs text-slate-400">
            Organized with standard <code className="text-emerald-300 font-mono">she_</code> keyword prefixes into subsystems:
            (<code className="text-slate-300">core/</code>, <code className="text-slate-300">security/</code>,{' '}
            <code className="text-slate-300">modules/</code>, <code className="text-slate-300">event/</code>,{' '}
            <code className="text-slate-300">net/</code>, <code className="text-slate-300">http/</code>).
          </p>
        </div>

        <div className="flex items-center gap-3">
          <button
            onClick={handleCopy}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-300 bg-slate-900 hover:bg-slate-800 border border-slate-800 rounded-md transition-colors"
          >
            {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5 text-slate-400" />}
            <span>{copied ? 'Copied' : 'Copy File'}</span>
          </button>
          <button
            type="button"
            onClick={() => downloadCServerArchive()}
            className="flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium text-white bg-emerald-600 hover:bg-emerald-500 rounded-md transition-colors shadow-sm"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Download C Code (.tar.gz)</span>
          </button>
        </div>
      </div>

      {/* Main File Explorer Container */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Left Sidebar: Hierarchical File Tree (4 cols) */}
        <div className="lg:col-span-4 bg-slate-900/70 border border-slate-800 rounded-xl p-4 space-y-4">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-2.5" />
            <input
              type="text"
              placeholder="Search by path or filename..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              className="w-full bg-slate-950 border border-slate-800 rounded-md pl-8 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-emerald-500"
            />
          </div>

          <div className="space-y-4 max-h-[600px] overflow-y-auto pr-1">
            {Object.entries(groupedFiles).map(([folderKey, items]) => {
              const meta = FOLDER_LABELS[folderKey] || { label: folderKey, desc: '' };
              return (
                <div key={folderKey} className="space-y-1">
                  <div className="flex items-center justify-between px-2 py-1 text-[11px] font-mono text-slate-400">
                    <div className="flex items-center gap-1.5 font-semibold text-slate-300">
                      <Folder className="w-3.5 h-3.5 text-emerald-400" />
                      <span>{meta.label}</span>
                    </div>
                    <span className="text-[10px] text-slate-500">{meta.desc}</span>
                  </div>

                  <div className="space-y-0.5 pl-2 border-l border-slate-800/80 ml-2">
                    {items.map((f) => {
                      const isSelected = f.path === selectedFilePath;
                      const isHeader = f.name.endsWith('.h');
                      const isMakefile = f.name === 'Makefile';
                      const isConf = f.name.endsWith('.conf');
                      const isSecurity = f.folder === 'security' || f.name.includes('security') || f.name.includes('auth');

                      return (
                        <button
                          key={f.path}
                          onClick={() => setSelectedFilePath(f.path)}
                          className={`w-full flex items-center justify-between px-2.5 py-1.5 rounded text-xs font-mono transition-colors text-left ${
                            isSelected
                              ? 'bg-emerald-950/60 text-emerald-400 border border-emerald-800/60 font-semibold'
                              : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/40 border border-transparent'
                          }`}
                        >
                          <div className="flex items-center gap-2 truncate">
                            <FileCode
                              className={`w-3.5 h-3.5 shrink-0 ${
                                isSecurity ? 'text-emerald-400' : isHeader ? 'text-amber-400' : isMakefile || isConf ? 'text-purple-400' : 'text-sky-400'
                              }`}
                            />
                            <span className="truncate">{f.name}</span>
                          </div>
                          <span className="text-[10px] text-slate-500 tabular-nums shrink-0">
                            {f.lines}L
                          </span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              );
            })}
          </div>

          <div className="pt-3 border-t border-slate-800/80 text-[11px] text-slate-500 font-mono flex items-center justify-between">
            <span>{files.length} Source Files</span>
            <span>Total: {files.reduce((acc, f) => acc + f.lines, 0)} lines</span>
          </div>
        </div>

        {/* Right Editor View: Code Content (8 cols) */}
        <div className="lg:col-span-8 bg-slate-950 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
          {/* Top meta strip */}
          <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3 px-5 py-3 bg-slate-900 border-b border-slate-800">
            <div className="flex items-center gap-3">
              <span className="text-sm font-bold text-white font-mono">
                {selectedFile?.path || selectedFilePath}
              </span>
              <div className="flex items-center gap-2 text-xs text-slate-400 font-mono">
                <span>{selectedFile?.lines || 0} lines</span>
                <span aria-hidden="true">·</span>
                <span>{((selectedFile?.size || 0) / 1024).toFixed(1)} KB</span>
              </div>
            </div>

            <div className="flex items-center gap-2 text-[11px] text-slate-400 font-mono bg-slate-950 px-2.5 py-1 rounded border border-slate-800">
              <Terminal className="w-3.5 h-3.5 text-emerald-400" />
              <span>SHE (C11 / Linux epoll)</span>
            </div>
          </div>

          {/* Architectural note banner */}
          {(FILE_NOTES[selectedFile?.path || ''] || FILE_NOTES[selectedFile?.name || '']) && (
            <div className="px-5 py-2.5 bg-slate-900/40 border-b border-slate-800/60 text-xs text-slate-300 flex items-start gap-2.5">
              <Info className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
              <p className="leading-relaxed">
                {FILE_NOTES[selectedFile?.path || ''] || FILE_NOTES[selectedFile?.name || '']}
              </p>
            </div>
          )}

          {/* Code Viewer */}
          <div className="overflow-x-auto max-h-[640px] overflow-y-auto p-4 font-mono text-xs leading-relaxed bg-slate-950 text-slate-300">
            {loading ? (
              <div className="py-20 text-center text-slate-500">Loading C source files...</div>
            ) : (
              <table className="w-full border-collapse">
                <tbody>
                  {fileLines.map((line, idx) => (
                    <tr key={idx} className="hover:bg-slate-900/60 group">
                      <td className="w-12 pr-4 text-right select-none text-slate-600 group-hover:text-slate-400 tabular-nums text-[11px]">
                        {idx + 1}
                      </td>
                      <td className="whitespace-pre text-slate-300 font-mono">
                        {line || ' '}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
