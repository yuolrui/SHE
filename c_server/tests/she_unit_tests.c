#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <arpa/inet.h>

#include "core/she_buffer.h"
#include "core/she_config.h"
#include "core/she_connection.h"
#include "core/she_server.h"
#include "http/she_http_parser.h"
#include "security/she_security.h"
#include "modules/mod_auth.h"
#include "modules/mod_vhost.h"
#include "modules/mod_status.h"
#include "modules/mod_metrics.h"
#include "modules/mod_cloud_mesh.h"
#include "modules/mod_tc_flower.h"
#include "modules/mod_ssl.h"
#include "modules/mod_websocket.h"
#include "modules/mod_deflate.h"
#include "modules/mod_fastcgi.h"
#include "modules/mod_http2.h"
#include "modules/mod_proxy.h"
#include "modules/mod_nanocore.h"
#include "modules/mod_neural_routing.h"
#include "modules/mod_waveguide.h"
#include "modules/mod_dtn_bundle.h"
#include "modules/mod_planetary_grid.h"
#include "modules/mod_sandbox.h"
#include "modules/mod_proxy_pool.h"
#include "modules/mod_mtls.h"
#include "modules/mod_io_uring.h"
#include "modules/mod_xds.h"
#include "modules/mod_profiler.h"
#include "modules/mod_dpu_offload.h"
#include "modules/mod_zk_attest.h"
#include "modules/mod_rdma.h"
#include "modules/mod_cpo.h"
#include "modules/mod_bbrv3.h"
#include "modules/mod_formal_fsm.h"
#include "modules/mod_afxdp.h"
#include "modules/mod_federation.h"
#include "modules/mod_replay.h"
#include "modules/mod_enclave.h"
#include "modules/mod_neuro_edge.h"
#include "modules/mod_keyvault.h"
#include "modules/mod_gpu_tee.h"
#include "modules/mod_mldsa_mesh.h"
#include "modules/mod_rdma_snap.h"
#include "modules/mod_cxl_fabric.h"
#include "modules/mod_orbital_mesh.h"
#include "modules/mod_mpc_telemetry.h"
#include "modules/mod_cxl_rdma.h"
#include "modules/mod_orbital_qkd.h"
#include "modules/mod_policy_synth.h"
#include "modules/mod_photonic_allreduce.h"
#include "modules/mod_tee_ledger.h"
#include "modules/mod_chaos_governor.h"
#include "modules/mod_photonic_hv.h"
#include "modules/mod_threshold_bft.h"
#include "modules/mod_carbon_sla.h"
#include "modules/mod_zk_optical.h"
#include "modules/mod_sovereign_migrate.h"
#include "modules/mod_thermal_guard.h"
#include "modules/mod_qrepeater.h"
#include "modules/mod_photonic_sched.h"
#include "modules/mod_verifiable_ai.h"
#include "modules/mod_orbital_cluster.h"
#include "modules/mod_microcode_evolve.h"
#include "modules/mod_bio_quorum.h"
#include "modules/mod_agi_fabric.h"
#include "modules/mod_silicon_heal.h"
#include "modules/mod_zk_invariance.h"
#include "modules/mod_cryo_switch.h"
#include "modules/mod_lagrange_relay.h"
#include "modules/mod_cheri_mte.h"
#include "modules/mod_swarm_beam.h"
#include "modules/mod_neutrino_ledger.h"
#include "modules/mod_rtl_equiv.h"
#include "modules/mod_oort_lens.h"
#include "modules/mod_adiabatic_gate.h"
#include "modules/mod_micro_hv_synth.h"
#include "modules/mod_pulsar_clock.h"
#include "modules/mod_vacuum_tdm.h"
#include "modules/mod_causal_cone.h"
#include "modules/mod_anyon_braid.h"
#include "modules/mod_holographic_mirror.h"
#include "modules/mod_lean_prover.h"
#include "modules/mod_floquet_qec.h"
#include "modules/mod_kramers_shaper.h"
#include "modules/mod_hott_kernel.h"
#include "modules/mod_yang_mills.h"
#include "modules/mod_casimir_switch.h"
#include "modules/mod_topos_ledger.h"
#include "modules/mod_string_net.h"
#include "modules/mod_bekenstein_buf.h"
#include "modules/mod_omega_prover.h"
#include "modules/mod_mera_router.h"
#include "modules/mod_schwinger_amp.h"
#include "modules/mod_martinlof_kernel.h"
#include "modules/mod_tqft_cobordism.h"
#include "modules/mod_symplectic_noether.h"
#include "modules/mod_cubical_modal.h"
#include "modules/mod_segal_space.h"
#include "modules/mod_landauer_buf.h"
#include "modules/mod_bisim_guard.h"
#include "modules/mod_operad_router.h"
#include "modules/mod_hawking_page.h"
#include "modules/mod_directed_univ.h"
#include "modules/mod_derived_stack.h"
#include "modules/mod_keldysh_buf.h"
#include "modules/mod_synthetic_diff.h"

static int g_tests_run = 0;
static int g_tests_passed = 0;

#define SHE_TEST_ASSERT(cond, msg) do { \
    g_tests_run++; \
    if (!(cond)) { \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        exit(1); \
    } \
    g_tests_passed++; \
} while (0)

static void test_buffer_subsystem(void) {
    she_buffer_t *b = she_buffer_init();
    SHE_TEST_ASSERT(b != NULL, "she_buffer_init returns non-NULL");
    SHE_TEST_ASSERT(she_buffer_is_empty(b) == 1, "new buffer is empty");

    SHE_TEST_ASSERT(she_buffer_copy_string(b, "SHE-") == 0, "copy string succeeds");
    SHE_TEST_ASSERT(she_buffer_append_string(b, "Phase13") == 0, "append string succeeds");
    SHE_TEST_ASSERT(strcmp(she_buffer_cstr(b), "SHE-Phase13") == 0, "buffer string matches");
    SHE_TEST_ASSERT(she_buffer_len(b) == 11, "buffer length matches 11");

    SHE_TEST_ASSERT(she_buffer_consume(b, 4) == 0, "consume 4 prefix bytes succeeds");
    SHE_TEST_ASSERT(strcmp(she_buffer_cstr(b), "Phase13") == 0, "buffer retains unconsumed tail");
    SHE_TEST_ASSERT(she_buffer_len(b) == 7, "buffer length updates after consume");

    she_buffer_reset(b);
    SHE_TEST_ASSERT(she_buffer_is_empty(b) == 1, "reset buffer is empty");
    she_buffer_free(b);
}

static void test_http_parser_and_sanitization(void) {
    she_http_request_t req;
    she_http_request_init(&req);

    const char *raw_get = "GET /docs/index.html?v=13 HTTP/1.1\r\nHost: localhost:8899\r\nConnection: keep-alive\r\n\r\n";
    size_t hlen = 0;
    int rc = she_http_request_parse(&req, raw_get, strlen(raw_get), &hlen);
    SHE_TEST_ASSERT(rc == 1, "valid HTTP/1.1 GET parses with rc=1");
    SHE_TEST_ASSERT(req.method == SHE_HTTP_METHOD_GET, "method is GET");
    SHE_TEST_ASSERT(strcmp(she_buffer_cstr(req.uri_path), "/docs/index.html") == 0, "path extracted");
    SHE_TEST_ASSERT(strcmp(she_buffer_cstr(req.uri_query), "v=13") == 0, "query extracted");
    SHE_TEST_ASSERT(req.keep_alive == 1, "keep_alive detected");

    she_http_request_reset(&req);
    const char *raw_trav = "GET /../../etc/passwd HTTP/1.1\r\nHost: localhost\r\n\r\n";
    rc = she_http_request_parse(&req, raw_trav, strlen(raw_trav), &hlen);
    SHE_TEST_ASSERT(rc == 1, "traversal request parses for sanitization");
    SHE_TEST_ASSERT(strstr(she_buffer_cstr(req.uri_path), "..") == NULL, "path traversal '..' stripped by sanitizer");

    /* Strict Content-Length parsing rejects non-numeric input */
    she_http_request_reset(&req);
    const char *bad_cl = "POST /api HTTP/1.1\r\nHost: localhost\r\nContent-Length: abc\r\n\r\n";
    rc = she_http_request_parse(&req, bad_cl, strlen(bad_cl), &hlen);
    SHE_TEST_ASSERT(rc == -1, "non-numeric Content-Length rejected with rc=-1");

    /* Exceeding SHE_MAX_HTTP_HEADERS returns -3 (431) */
    she_http_request_reset(&req);
    char many_headers[4096];
    size_t off = (size_t)snprintf(many_headers, sizeof(many_headers), "GET / HTTP/1.1\r\nHost: localhost\r\n");
    for (int i = 0; i < SHE_MAX_HTTP_HEADERS + 2; i++) {
        off += (size_t)snprintf(many_headers + off, sizeof(many_headers) - off, "X-H-%d: v\r\n", i);
    }
    snprintf(many_headers + off, sizeof(many_headers) - off, "\r\n");
    rc = she_http_request_parse(&req, many_headers, strlen(many_headers), &hlen);
    SHE_TEST_ASSERT(rc == -3, "excessive headers return -3 (431)");

    /* Strict Range header checks */
    she_http_request_reset(&req);
    const char *rev_range = "GET /index.html HTTP/1.1\r\nHost: localhost\r\nRange: bytes=5-2\r\n\r\n";
    rc = she_http_request_parse(&req, rev_range, strlen(rev_range), &hlen);
    SHE_TEST_ASSERT(rc == 1 && req.invalid_range == 1, "reversed range bytes=5-2 sets invalid_range");

    she_http_request_reset(&req);
    const char *zero_suffix = "GET /index.html HTTP/1.1\r\nHost: localhost\r\nRange: bytes=-0\r\n\r\n";
    rc = she_http_request_parse(&req, zero_suffix, strlen(zero_suffix), &hlen);
    SHE_TEST_ASSERT(rc == 1 && req.invalid_range == 1, "zero suffix range bytes=-0 sets invalid_range");

    she_http_request_free(&req);
}

static void test_security_engine(void) {
    she_security_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.enable_rate_limit = 1;
    cfg.rate_limit_rps = 5.0;
    cfg.rate_limit_burst = 3.0;
    cfg.strict_host_check = 1;
    cfg.enable_security_headers = 1;

    she_security_t *sec = she_security_init(&cfg);
    SHE_TEST_ASSERT(sec != NULL, "she_security_init succeeds");

    /* 3 burst tokens allowed, 4th blocked */
    SHE_TEST_ASSERT(she_security_check_rate_limit(sec, "192.0.2.10") == 1, "req 1 allowed");
    SHE_TEST_ASSERT(she_security_check_rate_limit(sec, "192.0.2.10") == 1, "req 2 allowed");
    SHE_TEST_ASSERT(she_security_check_rate_limit(sec, "192.0.2.10") == 1, "req 3 allowed");
    SHE_TEST_ASSERT(she_security_check_rate_limit(sec, "192.0.2.10") == 0, "req 4 blocked by token bucket");
    SHE_TEST_ASSERT(sec->total_rate_blocks == 1, "total_rate_blocks incremented");

    SHE_TEST_ASSERT(she_security_validate_host(sec, "localhost:8899") == 1, "valid host accepted");
    SHE_TEST_ASSERT(she_security_validate_host(sec, "bad.host/evil") == 0, "malicious host with slash rejected");

    /* Segment-accurate URI traversal validation */
    SHE_TEST_ASSERT(she_security_validate_uri("/..foo") == 1, "valid filename /..foo allowed");
    SHE_TEST_ASSERT(she_security_validate_uri("/../etc/passwd") == 0, "traversal /../etc/passwd blocked");

    /* Standalone Transfer-Encoding smuggling rejection */
    she_connection_t dummy_con;
    memset(&dummy_con, 0, sizeof(dummy_con));
    she_http_request_init(&dummy_con.request);
    size_t hlen = 0;
    const char *te_req = "POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n";
    SHE_TEST_ASSERT(she_http_request_parse(&dummy_con.request, te_req, strlen(te_req), &hlen) == 1, "TE header parsed");
    SHE_TEST_ASSERT(she_security_check_smuggling(&dummy_con) == -1, "standalone Transfer-Encoding rejected by smuggling check");
    she_http_request_free(&dummy_con.request);

    she_security_free(sec);
}

static void test_config_loader_and_plugins(void) {
    she_server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    strcpy(cfg.bind_ip, "0.0.0.0");
    cfg.port = 8899;

    int loaded = she_config_load_file(&cfg, "she.conf");
    SHE_TEST_ASSERT(loaded == 0, "she.conf loads cleanly");
    SHE_TEST_ASSERT(cfg.port == 8899, "configured port is 8899");

    uint64_t dur = 0;
    uint32_t ns_op = 0;
    SHE_TEST_ASSERT(she_nanocore_run_bench(10000, &dur, &ns_op) == 0, "nanocore bench runs cleanly");
    SHE_TEST_ASSERT(ns_op > 0, "nanocore latency > 0 ns");

    uint32_t risk = 0;
    char route[64] = {0};
    SHE_TEST_ASSERT(she_neural_predict_congestion(65002, 92, &risk, route, sizeof(route)) == 0, "neural prediction succeeds");
    SHE_TEST_ASSERT(risk >= 80, "high load yields high risk");

    uint32_t lat_ps = 0;
    SHE_TEST_ASSERT(she_waveguide_route_photon_packet(2, 4096, &lat_ps) == 0, "waveguide routes packet");
    SHE_TEST_ASSERT(lat_ps > 0 && lat_ps < 100, "waveguide latency is picosecond scale");

    char bid[64] = {0};
    SHE_TEST_ASSERT(she_dtn_dispatch_bundle("dtn://mars-relay-01/telemetry", 1024, bid, sizeof(bid)) == 0, "dtn bundle dispatches");
    SHE_TEST_ASSERT(strncmp(bid, "bpv7-", 5) == 0, "bundle id has bpv7- prefix");

    char zone[32] = {0};
    uint32_t carbon = 0;
    SHE_TEST_ASSERT(she_grid_balance_compute(450, zone, sizeof(zone), &carbon) == 0, "grid balance succeeds");
    SHE_TEST_ASSERT(carbon <= 15, "placed zone satisfies clean carbon intensity");

    she_sandbox_state_t sb;
    SHE_TEST_ASSERT(she_sandbox_audit_profile(&sb) == 0, "sandbox audit succeeds");
    SHE_TEST_ASSERT(sb.allowed_syscalls > 0, "sandbox allowlist populated");

    int slot = -1;
    SHE_TEST_ASSERT(she_proxy_pool_acquire_upstream("127.0.0.1:3000", &slot) == 0, "proxy pool acquires upstream");
    SHE_TEST_ASSERT(slot >= 0, "proxy pool returns valid slot id");
    SHE_TEST_ASSERT(she_proxy_pool_release_upstream(slot) == 0, "proxy pool releases slot cleanly");

    char fp[65] = {0};
    SHE_TEST_ASSERT(she_ssl_verify_mtls_client_cert("spiffe://she.mesh/ns/prod/sa/api", fp, sizeof(fp)) == 0, "valid SPIFFE ID verified");
    SHE_TEST_ASSERT(strlen(fp) == 64, "mTLS SHA-256 fingerprint is 64 hex chars");
    SHE_TEST_ASSERT(she_ssl_verify_mtls_client_cert("spiffe://untrusted.org/evil", fp, sizeof(fp)) != 0, "untrusted SPIFFE domain rejected");

    uint64_t cqe_seq = 0;
    SHE_TEST_ASSERT(she_fdevent_uring_submit_sendfile(1, 0, 65536U, &cqe_seq) == 0, "io_uring sendfile SQE succeeds");
    SHE_TEST_ASSERT(cqe_seq > 0ULL, "io_uring returns valid CQE completion sequence");

    uint64_t xds_ver = 0;
    SHE_TEST_ASSERT(she_cloud_mesh_sync_xds_snapshot("xds://global.she.mesh:18000", &xds_ver) == 0, "xDS delta snapshot sync succeeds");
    SHE_TEST_ASSERT(xds_ver > 0ULL, "xDS snapshot version incremented");
    SHE_TEST_ASSERT(she_xds_set_canary_weight("eu-central-1", 30U) == 0, "xDS canary weight updated for valid region");
    SHE_TEST_ASSERT(she_xds_set_canary_weight("nonexistent-region", 10U) != 0, "xDS rejects unknown region");

    uint64_t samples = 0;
    char alert_st[32] = {0};
    SHE_TEST_ASSERT(she_profiler_capture_flamegraph(100U, &samples) == 0, "flamegraph capture succeeds");
    SHE_TEST_ASSERT(samples == 1000ULL, "100ms capture yields 1000 samples");
    SHE_TEST_ASSERT(she_profiler_evaluate_alerts(NULL, alert_st, sizeof(alert_st)) == 0, "alertmanager evaluator runs cleanly");
    SHE_TEST_ASSERT(strcmp(alert_st, "OK_NOMINAL") == 0, "nominal alert state confirmed");

    uint64_t offloaded_flows = 0;
    SHE_TEST_ASSERT(she_dpu_offload_tls_flow(1024U, "strict-waf", &offloaded_flows) == 0, "DPU HW flow offload succeeds");
    SHE_TEST_ASSERT(offloaded_flows > 0ULL, "DPU offloaded flows counter incremented");
    SHE_TEST_ASSERT(she_dpu_offload_tls_flow(0U, "", &offloaded_flows) != 0, "chaos: DPU rejects invalid flow_id=0");

    char zk_commit[65] = {0};
    uint32_t verify_us = 0;
    SHE_TEST_ASSERT(she_zk_generate_compliance_proof("eu-gdpr-sovereign", zk_commit, sizeof(zk_commit), &verify_us) == 0, "ZK compliance proof generated");
    SHE_TEST_ASSERT(strlen(zk_commit) == 64, "ZK commitment is 64-char SHA-256 hex");
    SHE_TEST_ASSERT(verify_us > 0U && verify_us < 1000U, "ZK verification under 1ms");
    SHE_TEST_ASSERT(she_zk_generate_compliance_proof("", zk_commit, sizeof(zk_commit), &verify_us) != 0, "chaos: ZK rejects empty claim");

    SHE_TEST_ASSERT(she_rdma_post_send_chunkqueue(201U, 0x7A000010ULL, 1048576ULL) == 0, "RDMA RoCEv2 post-send succeeds");
    SHE_TEST_ASSERT(she_rdma_post_send_chunkqueue(0U, 0ULL, 0ULL) != 0, "chaos: RDMA rejects zero qp_num/bytes");

    uint64_t cpo_gbps = 0ULL;
    SHE_TEST_ASSERT(she_cpo_tune_optical_lane(1U, -2, &cpo_gbps) == 0, "CPO optical lane 1 tunes cleanly");
    SHE_TEST_ASSERT(cpo_gbps == 3200ULL, "CPO 8x400G aggregate equals 3200 Gbps");
    SHE_TEST_ASSERT(she_cpo_tune_optical_lane(99U, 20, &cpo_gbps) != 0, "chaos: CPO rejects out-of-range lane/power");

    uint64_t pacing_bps = 0ULL;
    SHE_TEST_ASSERT(she_bbrv3_pace_flow(101U, 180U, 40000U, &pacing_bps) == 0, "BBRv3 neural pacer succeeds");
    SHE_TEST_ASSERT(pacing_bps == 50000000000ULL, "BBRv3 ProbeBW UP applies 1.25x gain on 40Gbps");
    SHE_TEST_ASSERT(she_bbrv3_pace_flow(0U, 0U, 0U, &pacing_bps) != 0, "chaos: BBRv3 rejects zero flow/rtt/bw");

    uint32_t formal_checked = 0U;
    uint32_t formal_violations = 99U;
    SHE_TEST_ASSERT(she_formal_run_proof_suite(&formal_checked, &formal_violations) == 0, "Formal FSM proof suite verifies all states");
    SHE_TEST_ASSERT(formal_checked == 6U && formal_violations == 0U, "Formal FSM reports 6 verified rules and 0 violations");
    SHE_TEST_ASSERT(she_fsm_verify_invariant(NULL) != 0, "chaos: Formal FSM catches NULL connection invariant");

    uint64_t umem_frames = 0ULL;
    SHE_TEST_ASSERT(she_afxdp_bind_umem_ring("eth0", 0U, &umem_frames) == 0, "AF_XDP binds eth0 queue 0 UMEM cleanly");
    SHE_TEST_ASSERT(umem_frames == 16384ULL, "AF_XDP reports 16384 registered UMEM frames");
    SHE_TEST_ASSERT(she_afxdp_bind_umem_ring("", 99U, &umem_frames) != 0, "chaos: AF_XDP rejects empty ifname / out-of-range queue");

    uint64_t fed_epoch = 0ULL;
    SHE_TEST_ASSERT(she_federation_sync_policy("eu-west-mesh", "zero-trust-strict", &fed_epoch) == 0, "Federation syncs eu-west-mesh policy");
    SHE_TEST_ASSERT(fed_epoch > 1042ULL, "Federation increments global Raft policy epoch");
    SHE_TEST_ASSERT(she_federation_sync_policy("unknown-cluster", "p", &fed_epoch) != 0, "chaos: Federation rejects unknown cluster_id");

    uint64_t replay_seq = 0ULL;
    char replay_chk[17] = {0};
    SHE_TEST_ASSERT(she_replay_record_event("GET", "/federation-status", 200, &replay_seq) == 0, "Replay tracer records event cleanly");
    SHE_TEST_ASSERT(she_replay_verify_trace(replay_seq, replay_chk, sizeof(replay_chk)) == 0 && strlen(replay_chk) == 16, "Replay verifies deterministic 16-hex hash");
    SHE_TEST_ASSERT(she_replay_verify_trace(0ULL, replay_chk, sizeof(replay_chk)) != 0, "chaos: Replay rejects invalid seq=0");

    char tee_meas[65] = {0};
    SHE_TEST_ASSERT(she_enclave_verify_quote("AMD-SEV-SNP", "prod-quote-01", tee_meas, sizeof(tee_meas)) == 0 && strlen(tee_meas) == 64, "Enclave verifies AMD-SEV-SNP attestation quote");
    SHE_TEST_ASSERT(she_enclave_verify_quote("INTEL-TDX", "tdx-nonce-02", tee_meas, sizeof(tee_meas)) == 0 && strlen(tee_meas) == 64, "Enclave verifies INTEL-TDX attestation quote");
    SHE_TEST_ASSERT(she_enclave_verify_quote("UNTRUSTED-CPU", "nonce", tee_meas, sizeof(tee_meas)) != 0, "chaos: Enclave rejects unsupported TEE platform");

    uint32_t neuro_mv = 0U;
    char neuro_verdict[24] = {0};
    SHE_TEST_ASSERT(she_neuro_classify_spike(401U, 120U, &neuro_mv, neuro_verdict, sizeof(neuro_verdict)) == 0 && strcmp(neuro_verdict, "BENIGN_PASS") == 0, "Neuromorphic edge classifies nominal ISI as BENIGN_PASS");
    SHE_TEST_ASSERT(she_neuro_classify_spike(403U, 15U, &neuro_mv, neuro_verdict, sizeof(neuro_verdict)) == 0 && neuro_mv >= 70U && strcmp(neuro_verdict, "SPIKE_ANOMALY_DROP") == 0, "Neuromorphic STDP fires SPIKE_ANOMALY_DROP on rapid burst ISI < 25us");
    SHE_TEST_ASSERT(she_neuro_classify_spike(0U, 0U, &neuro_mv, neuro_verdict, sizeof(neuro_verdict)) != 0, "chaos: Neuromorphic classifier rejects flow_id=0 / isi_us=0");

    char kv_key_id[33] = {0};
    uint64_t kv_epoch = 0ULL;
    SHE_TEST_ASSERT(she_keyvault_seal_session_key("sovereign-ai", 3600U, kv_key_id, sizeof(kv_key_id), &kv_epoch) == 0 && strncmp(kv_key_id, "kv-", 3) == 0, "KeyVault seals ephemeral key with kv- prefix");
    SHE_TEST_ASSERT(kv_epoch > 880ULL, "KeyVault increments rotation epoch cleanly");
    SHE_TEST_ASSERT(she_keyvault_seal_session_key("sovereign-ai", 99999U, kv_key_id, sizeof(kv_key_id), &kv_epoch) != 0, "chaos: KeyVault rejects out-of-bounds TTL > 86400");

    char gpu_digest[65] = {0};
    SHE_TEST_ASSERT(she_gpu_tee_attest_context(0U, "llama4-405b-fp8", gpu_digest, sizeof(gpu_digest)) == 0 && strlen(gpu_digest) == 64, "GPU TEE attests device 0 context with 64-hex SHA-256");
    SHE_TEST_ASSERT(she_gpu_tee_attest_context(99U, "bad-gpu", gpu_digest, sizeof(gpu_digest)) != 0, "chaos: GPU TEE rejects out-of-range device_id=99");

    char mldsa_sig[65] = {0};
    SHE_TEST_ASSERT(she_pqc_mldsa_verify_envelope("she-ctrl-primary", "route-epoch-20", mldsa_sig, sizeof(mldsa_sig)) == 0 && strlen(mldsa_sig) == 64, "ML-DSA-87 + Ed25519 verifies trusted she- control plane envelope");
    SHE_TEST_ASSERT(she_pqc_mldsa_verify_envelope("rogue-node-x", "tampered", mldsa_sig, sizeof(mldsa_sig)) != 0, "chaos: ML-DSA mesh rejects untrusted signer prefix");

    char snap_id[48] = {0};
    char snap_merkle[65] = {0};
    SHE_TEST_ASSERT(she_rdma_snap_commit("us-west-2", 5001ULL, snap_id, sizeof(snap_id), snap_merkle, sizeof(snap_merkle)) == 0 && strncmp(snap_id, "snap-", 5) == 0 && strlen(snap_merkle) == 64, "RDMA snapshot commits us-west-2 Merkle root");
    SHE_TEST_ASSERT(she_rdma_snap_commit("invalid-region", 0ULL, snap_id, sizeof(snap_id), snap_merkle, sizeof(snap_merkle)) != 0, "chaos: RDMA snapshot rejects invalid region / seq=0");

    uint64_t cxl_addr = 0ULL;
    SHE_TEST_ASSERT(she_cxl_alloc_coherent_page(0U, 2097152ULL, &cxl_addr) == 0 && (cxl_addr >> 56) == 0xC1ULL, "CXL 3.1 coherent page allocates in pool 0 with 0xC1 prefix");
    SHE_TEST_ASSERT(she_cxl_alloc_coherent_page(99U, 0ULL, &cxl_addr) != 0, "chaos: CXL 3.1 rejects out-of-range pool_id=99 / zero bytes");

    uint32_t orb_snr = 0U;
    char orb_lock[24] = {0};
    SHE_TEST_ASSERT(she_orbital_route_laser_link("LEO-STAR-01", 420U, &orb_snr, orb_lock, sizeof(orb_lock)) == 0 && strcmp(orb_lock, "OPLL_LOCKED") == 0, "Orbital OISL routes LEO-STAR-01 with OPLL_LOCKED");
    SHE_TEST_ASSERT(she_orbital_route_laser_link("ROGUE-SAT", 99999U, &orb_snr, orb_lock, sizeof(orb_lock)) != 0, "chaos: Orbital OISL rejects untrusted sat prefix / excessive Doppler");

    char mpc_hex[65] = {0};
    uint64_t mpc_sum = 0ULL;
    SHE_TEST_ASSERT(she_mpc_aggregate_telemetry("eu-sovereign-ai", 12500ULL, mpc_hex, sizeof(mpc_hex), &mpc_sum) == 0 && strlen(mpc_hex) == 64 && mpc_sum > 4820000ULL, "Confidential MPC aggregates 3-party SPDZ cohort sum with SHA-256 transcript");
    SHE_TEST_ASSERT(she_mpc_aggregate_telemetry("invalid-cohort", 0ULL, mpc_hex, sizeof(mpc_hex), &mpc_sum) != 0, "chaos: Confidential MPC rejects invalid cohort / zero metric");

    uint64_t cr_rkey = 0ULL;
    uint32_t cr_rtt = 0U;
    SHE_TEST_ASSERT(she_cxl_rdma_bridge_page(0U, 2U, 4194304ULL, &cr_rkey, &cr_rtt) == 0 && (cr_rkey >> 56) == 0x88ULL && cr_rtt > 0U, "CXL-over-RDMA bridges pool 0 to rack 2 with 0x88 RDMA rkey");
    SHE_TEST_ASSERT(she_cxl_rdma_bridge_page(9U, 99U, 0ULL, &cr_rkey, &cr_rtt) != 0, "chaos: CXL-over-RDMA rejects invalid pool/rack/zero bytes");

    uint32_t oq_qber = 0U;
    char oq_key[65] = {0};
    SHE_TEST_ASSERT(she_orbital_qkd_handoff("LEO-STAR-01", "GND-ZURICH-01", &oq_qber, oq_key, sizeof(oq_key)) == 0 && oq_qber < 1100U && strlen(oq_key) == 64, "Orbital QKD handoff derives 64-hex BB84 key with QBER < 11%");
    SHE_TEST_ASSERT(she_orbital_qkd_handoff("ROGUE-SAT", "BAD-GND", &oq_qber, oq_key, sizeof(oq_key)) != 0, "chaos: Orbital QKD rejects untrusted satellite or ground station");

    uint32_t ps_insns = 0U;
    char ps_proof[65] = {0};
    SHE_TEST_ASSERT(she_policy_synth_compile("isolate-tenant-kv-cache", &ps_insns, ps_proof, sizeof(ps_proof)) == 0 && ps_insns >= 64U && strlen(ps_proof) == 64, "Formal Policy Synth compiles intent into verified eBPF instructions + SHA-256");
    SHE_TEST_ASSERT(she_policy_synth_compile("unsafe_permit_any_root", &ps_insns, ps_proof, sizeof(ps_proof)) != 0, "chaos: Formal Policy Synth rejects unsafe/permit_any intent");

    uint32_t ph_step_ns = 0U;
    SHE_TEST_ASSERT(she_photonic_allreduce_step(0U, 16777216ULL, &ph_step_ns) == 0 && ph_step_ns > 0U && ph_step_ns < 500U, "Photonic AllReduce executes 16MB Ring-0 step in sub-500ns");
    SHE_TEST_ASSERT(she_photonic_allreduce_step(99U, 0ULL, &ph_step_ns) != 0, "chaos: Photonic AllReduce rejects invalid ring_id / zero bytes");

    char ledger_root[65] = {0};
    SHE_TEST_ASSERT(she_tee_ledger_append("she-sev-snp-eu01", "policy-epoch-23", ledger_root, sizeof(ledger_root)) == 0 && strlen(ledger_root) == 64, "TEE Merkle Ledger commits chained 64-hex SHA-256 root");
    SHE_TEST_ASSERT(she_tee_ledger_append("tamper-rogue-node", "unsigned", ledger_root, sizeof(ledger_root)) != 0, "chaos: TEE Merkle Ledger rejects tampered actor or unsigned digest");

    uint32_t chaos_rec_us = 0U;
    char chaos_verdict[32] = {0};
    SHE_TEST_ASSERT(she_chaos_inject_fault("packet-jitter", 15U, &chaos_rec_us, chaos_verdict, sizeof(chaos_verdict)) == 0 && strcmp(chaos_verdict, "ZERO_LOSS_DRAINED") == 0, "Chaos Governor completes packet-jitter drill with ZERO_LOSS_DRAINED");
    SHE_TEST_ASSERT(she_chaos_inject_fault("packet-jitter", 95U, &chaos_rec_us, chaos_verdict, sizeof(chaos_verdict)) != 0, "chaos: Chaos Governor blocks injection exceeding 50% blast radius cap");

    uint64_t hv_vfid = 0ULL;
    SHE_TEST_ASSERT(she_photonic_hv_slice(1U, 4096ULL, &hv_vfid) == 0 && (hv_vfid >> 56) == 0xF4ULL, "Photonic HV slices 4096 pages for tenant 1 with 0xF4 vfabric_id");
    SHE_TEST_ASSERT(she_photonic_hv_slice(0U, 0ULL, &hv_vfid) != 0, "chaos: Photonic HV rejects tenant_id=0 / zero pages");

    char bft_sig[65] = {0};
    SHE_TEST_ASSERT(she_threshold_bft_seal("epoch-24-leo", 5U, bft_sig, sizeof(bft_sig)) == 0 && strlen(bft_sig) == 64, "Threshold BFT seals epoch-24-leo checkpoint with quorum 5");
    SHE_TEST_ASSERT(she_threshold_bft_seal("split-brain-rogue", 1U, bft_sig, sizeof(bft_sig)) != 0, "chaos: Threshold BFT rejects split/rogue epoch or quorum < 3");

    uint32_t cs_gco2 = 0U;
    char cs_tier[28] = {0};
    SHE_TEST_ASSERT(she_carbon_sla_route("nordic-hydro", 350U, &cs_gco2, cs_tier, sizeof(cs_tier)) == 0 && strcmp(cs_tier, "ZERO_CARBON_EXPRESS") == 0, "Carbon SLA routes nordic-hydro 350MW with ZERO_CARBON_EXPRESS");
    SHE_TEST_ASSERT(she_carbon_sla_route("coal-unknown", 9999U, &cs_gco2, cs_tier, sizeof(cs_tier)) != 0, "chaos: Carbon SLA rejects unknown region or excessive MW budget");

    char zko_proof[65] = {0};
    SHE_TEST_ASSERT(she_zk_optical_route(1U, "sovereign-eu", zko_proof, sizeof(zko_proof)) == 0 && strlen(zko_proof) == 64, "ZK Optical routes lambda 1 with 64-hex SHA-256 policy proof");
    SHE_TEST_ASSERT(she_zk_optical_route(99U, "bypass-rogue", zko_proof, sizeof(zko_proof)) != 0, "chaos: ZK Optical rejects out-of-range lambda or bypass/rogue tag");

    uint64_t mig_us = 0ULL;
    SHE_TEST_ASSERT(she_sovereign_migrate("eu-frankfurt-snp", "ch-zurich-tdx", &mig_us) == 0 && mig_us > 0ULL && mig_us < 1000ULL, "Sovereign Migrate hands off eu-frankfurt-snp -> ch-zurich-tdx sub-ms");
    SHE_TEST_ASSERT(she_sovereign_migrate("rogue-node", "eu-frankfurt-snp", &mig_us) != 0, "chaos: Sovereign Migrate rejects untrusted enclave prefix");

    char tg_action[28] = {0};
    SHE_TEST_ASSERT(she_thermal_guard_check(1U, 64000U, 8200U, tg_action, sizeof(tg_action)) == 0 && strcmp(tg_action, "NOMINAL_COOLING") == 0, "Thermal Guard validates nominal cooling at 64C / 8.2kW");
    SHE_TEST_ASSERT(she_thermal_guard_check(0U, 120000U, 30000U, tg_action, sizeof(tg_action)) != 0 && strcmp(tg_action, "THERMAL_EMERGENCY_HALT") == 0, "chaos: Thermal Guard halts out-of-bounds rack/thermal/power spike");

    uint32_t qr_fid = 0U;
    SHE_TEST_ASSERT(she_qrepeater_swap("leo-relay-01", "lunar-l1-hub", &qr_fid) == 0 && qr_fid >= 9800U, "QRepeater swaps leo-relay-01 <-> lunar-l1-hub with fidelity >= 98%");
    SHE_TEST_ASSERT(she_qrepeater_swap("rogue-intercept", "lunar-l1-hub", &qr_fid) != 0, "chaos: QRepeater rejects rogue/intercept repeater hop");

    uint32_t sched_jitter = 0U;
    SHE_TEST_ASSERT(she_photonic_sched_tick(250U, 4096ULL, &sched_jitter) == 0 && sched_jitter > 0U && sched_jitter < 100U, "Photonic Sched ticks 250ns slot for workload 4096 with sub-100ps jitter");
    SHE_TEST_ASSERT(she_photonic_sched_tick(10U, 0ULL, &sched_jitter) != 0, "chaos: Photonic Sched rejects sub-minimum slot_ns or workload=0");

    char vai_receipt[65] = {0};
    SHE_TEST_ASSERT(she_verifiable_ai_attest("llama4-405b-fp8", "a1b2c3d4e5f6", vai_receipt, sizeof(vai_receipt)) == 0 && strlen(vai_receipt) == 64, "Verifiable AI emits chained 64-hex SHA-256 inference receipt");
    SHE_TEST_ASSERT(she_verifiable_ai_attest("tamper-rogue-model", "unsigned", vai_receipt, sizeof(vai_receipt)) != 0, "chaos: Verifiable AI rejects tampered model or unsigned hash");

    uint32_t oc_gbps = 0U;
    SHE_TEST_ASSERT(she_orbital_cluster_sync("sun-sync-ai-01", 8192ULL, &oc_gbps) == 0 && oc_gbps >= 8460U, "Orbital Cluster syncs sun-sync-ai-01 step 8192 with >= 8460 Gbps");
    SHE_TEST_ASSERT(she_orbital_cluster_sync("rogue-cluster", 0ULL, &oc_gbps) != 0, "chaos: Orbital Cluster rejects rogue cluster or step=0");

    char mce_hex[65] = {0};
    SHE_TEST_ASSERT(she_microcode_evolve("xdp-pqc-parser", 420U, mce_hex, sizeof(mce_hex)) == 0 && strlen(mce_hex) == 64, "Microcode Evolve synthesizes verified 64-hex bitstream for xdp-pqc-parser");
    SHE_TEST_ASSERT(she_microcode_evolve("unsafe-bypass", 5U, mce_hex, sizeof(mce_hex)) != 0, "chaos: Microcode Evolve rejects unsafe stage or out-of-range timing");

    char bq_hex[65] = {0};
    SHE_TEST_ASSERT(she_bio_quorum_authorize("kernel-microcode-commit", 5U, bq_hex, sizeof(bq_hex)) == 0 && strlen(bq_hex) == 64, "Bio Quorum authorizes kernel-microcode-commit with 5 signers and 64-hex PQC seal");
    SHE_TEST_ASSERT(she_bio_quorum_authorize("spoof-op", 1U, bq_hex, sizeof(bq_hex)) != 0, "chaos: Bio Quorum rejects spoofed op or quorum < 3");

    char af_hex[65] = {0};
    SHE_TEST_ASSERT(she_agi_fabric_dispatch("eu-sovereign-core", 90210ULL, af_hex, sizeof(af_hex)) == 0 && strlen(af_hex) == 64, "AGI Fabric dispatches eu-sovereign-core tensor 90210 with 64-hex sovereign route");
    SHE_TEST_ASSERT(she_agi_fabric_dispatch("sanctioned-leak-node", 0ULL, af_hex, sizeof(af_hex)) != 0, "chaos: AGI Fabric blocks sanctioned/leak region or tensor=0");

    uint32_t sh_mv = 0U;
    SHE_TEST_ASSERT(she_silicon_heal_lane(1U, 12U, &sh_mv) == 0 && sh_mv >= 285U, "Silicon Heal recovers die 1 lane 12 with eye margin >= 285mV");
    SHE_TEST_ASSERT(she_silicon_heal_lane(0U, 999U, &sh_mv) != 0, "chaos: Silicon Heal rejects die_id=0 or out-of-range lane");

    char zki_hex[65] = {0};
    SHE_TEST_ASSERT(she_zk_invariance_prove("zero-cross-tenant-leak", 2801ULL, zki_hex, sizeof(zki_hex)) == 0 && strlen(zki_hex) == 64, "ZK Invariance proves zero-cross-tenant-leak epoch 2801 with 64-hex proof");
    SHE_TEST_ASSERT(she_zk_invariance_prove("violate-bypass-rule", 0ULL, zki_hex, sizeof(zki_hex)) != 0, "chaos: ZK Invariance rejects violate/bypass rule or epoch=0");

    uint64_t cryo_bw = 0ULL;
    SHE_TEST_ASSERT(she_cryo_switch_route(1U, 350U, &cryo_bw) == 0 && cryo_bw >= 4800ULL, "Cryo Switch routes bank 1 at 350mK with >= 4800 Gbps");
    SHE_TEST_ASSERT(she_cryo_switch_route(99U, 9999U, &cryo_bw) != 0, "chaos: Cryo Switch rejects out-of-range bank or super-threshold temperature");

    char lr_seal[65] = {0};
    SHE_TEST_ASSERT(she_lagrange_relay_sync("l2-jwst-halo-01", 44096ULL, lr_seal, sizeof(lr_seal)) == 0 && strlen(lr_seal) == 64, "Lagrange Relay syncs l2-jwst-halo-01 frame 44096 with 64-hex seal");
    SHE_TEST_ASSERT(she_lagrange_relay_sync("rogue-jammed-beacon", 0ULL, lr_seal, sizeof(lr_seal)) != 0, "chaos: Lagrange Relay rejects rogue/jammed station or frame=0");

    char cm_cap[65] = {0};
    SHE_TEST_ASSERT(she_cheri_mte_seal_cap("rx-ring-zero-copy", 1048576ULL, 65536U, cm_cap, sizeof(cm_cap)) == 0 && strlen(cm_cap) == 64, "CHERI MTE seals rx-ring-zero-copy capability with 64-hex digest");
    SHE_TEST_ASSERT(she_cheri_mte_seal_cap("overflow-uaf-ptr", 0ULL, 0U, cm_cap, sizeof(cm_cap)) != 0, "chaos: CHERI MTE traps overflow/UAF tag or zero base/len");

    uint64_t swarm_bps = 0ULL;
    SHE_TEST_ASSERT(she_swarm_beam_steer("swarm-l5-dyson-01", 1200U, &swarm_bps) == 0 && swarm_bps >= 1000000000000ULL, "Swarm Beam steers swarm-l5-dyson-01 at 1200 mAU with >= 1 Tbps");
    SHE_TEST_ASSERT(she_swarm_beam_steer("rogue-jammed-beacon", 999999U, &swarm_bps) != 0, "chaos: Swarm Beam rejects rogue/jammed node or out-of-range AU");

    char nl_hex[65] = {0};
    SHE_TEST_ASSERT(she_neutrino_ledger_commit("tmr-core-01", 30001ULL, nl_hex, sizeof(nl_hex)) == 0 && strlen(nl_hex) == 64, "Neutrino Ledger commits tmr-core-01 seq 30001 with 64-hex hash");
    SHE_TEST_ASSERT(she_neutrino_ledger_commit("seu-corrupt-shard", 0ULL, nl_hex, sizeof(nl_hex)) != 0, "chaos: Neutrino Ledger traps SEU-corrupt shard or seq=0");

    char rtl_hex[65] = {0};
    SHE_TEST_ASSERT(she_rtl_equiv_verify("alu-pqc-pipe-0", 990400ULL, rtl_hex, sizeof(rtl_hex)) == 0 && strlen(rtl_hex) == 64, "RTL Equiv proves alu-pqc-pipe-0 cycle 990400 with 64-hex digest");
    SHE_TEST_ASSERT(she_rtl_equiv_verify("mismatch-drift-unit", 0ULL, rtl_hex, sizeof(rtl_hex)) != 0, "chaos: RTL Equiv traps mismatch/drift unit or cycle=0");

    uint64_t oort_snr = 0ULL;
    SHE_TEST_ASSERT(she_oort_lens_align("sgl-focal-550au", 42U, &oort_snr) == 0 && oort_snr >= 48ULL, "Oort Lens locks sgl-focal-550au at 42 arcsec with >= 48 dB SNR");
    SHE_TEST_ASSERT(she_oort_lens_align("rogue-jammed-oort", 9999U, &oort_snr) != 0, "chaos: Oort Lens rejects rogue/jammed beacon or out-of-range arcsec");

    uint64_t adia_ops = 0ULL;
    SHE_TEST_ASSERT(she_adiabatic_gate_budget(1U, 450U, &adia_ops) == 0 && adia_ops >= 45000000000ULL, "Adiabatic Gate enforces rail 1 at 450 pJ with >= 45 Gops");
    SHE_TEST_ASSERT(she_adiabatic_gate_budget(99U, 1U, &adia_ops) != 0, "chaos: Adiabatic Gate rejects out-of-range rail or sub-minimum pJ");

    char mhv_hex[65] = {0};
    SHE_TEST_ASSERT(she_micro_hv_synth("iommu-zero-copy-hv", 31001ULL, mhv_hex, sizeof(mhv_hex)) == 0 && strlen(mhv_hex) == 64, "Micro HV Synth proves iommu-zero-copy-hv lemma 31001 with 64-hex proof");
    SHE_TEST_ASSERT(she_micro_hv_synth("unsafe-bypass-hv", 0ULL, mhv_hex, sizeof(mhv_hex)) != 0, "chaos: Micro HV Synth rejects unsafe domain or lemma=0");

    uint64_t psr_jitter = 0ULL;
    SHE_TEST_ASSERT(she_pulsar_clock_sync("psr-j0437-4715", 60912ULL, &psr_jitter) == 0 && psr_jitter > 0ULL && psr_jitter < 50ULL, "Pulsar Clock syncs psr-j0437-4715 MJD 60912 with sub-50as jitter");
    SHE_TEST_ASSERT(she_pulsar_clock_sync("rogue-spoof-pulsar", 0ULL, &psr_jitter) != 0, "chaos: Pulsar Clock rejects rogue/spoof pulsar or mjd=0");

    uint64_t vtdm_slots = 0ULL;
    SHE_TEST_ASSERT(she_vacuum_tdm_allocate(1U, 15U, &vtdm_slots) == 0 && vtdm_slots >= 15000000000000ULL, "Vacuum TDM allocates channel 1 at 15dB with >= 15 THz optical slots");
    SHE_TEST_ASSERT(she_vacuum_tdm_allocate(99U, 1U, &vtdm_slots) != 0, "chaos: Vacuum TDM rejects out-of-range channel or sub-minimum squeeze");

    char cc_seal[65] = {0};
    SHE_TEST_ASSERT(she_causal_cone_commit("lorentz-eu-01", 32001ULL, cc_seal, sizeof(cc_seal)) == 0 && strlen(cc_seal) == 64, "Causal Cone commits lorentz-eu-01 seq 32001 with 64-hex seal");
    SHE_TEST_ASSERT(she_causal_cone_commit("acausal-paradox-fork", 0ULL, cc_seal, sizeof(cc_seal)) != 0, "chaos: Causal Cone rejects acausal/paradox epoch or seq=0");

    char ab_unitary[65] = {0};
    SHE_TEST_ASSERT(she_anyon_braid_seal("fib-tau-lattice-01", 8U, ab_unitary, sizeof(ab_unitary)) == 0 && strlen(ab_unitary) == 64, "Anyon Braid seals fib-tau-lattice-01 charge 8 with 64-hex unitary");
    SHE_TEST_ASSERT(she_anyon_braid_seal("decohere-rogue-braid", 99U, ab_unitary, sizeof(ab_unitary)) != 0, "chaos: Anyon Braid traps decohere/rogue braid or out-of-range charge");

    uint64_t holo_addr = 0ULL;
    SHE_TEST_ASSERT(she_holographic_mirror("ads-cft-eu-01", 4096ULL, &holo_addr) == 0 && holo_addr >= 0x90000000ULL, "Holographic Mirror maps ads-cft-eu-01 4096 bits to >= 0x90000000 bulk addr");
    SHE_TEST_ASSERT(she_holographic_mirror("leak-corrupt-surface", 8ULL, &holo_addr) != 0, "chaos: Holographic Mirror rejects leak/corrupt boundary or sub-min bits");

    char lp_cert[65] = {0};
    SHE_TEST_ASSERT(she_lean_prover_check("cft-unitarity-inv", 33001ULL, lp_cert, sizeof(lp_cert)) == 0 && strlen(lp_cert) == 64, "Lean4 Prover certifies cft-unitarity-inv steps 33001 with 64-hex cert");
    SHE_TEST_ASSERT(she_lean_prover_check("unsound-sorry-admit", 0ULL, lp_cert, sizeof(lp_cert)) != 0, "chaos: Lean4 Prover rejects unsound/sorry theorem or steps=0");

    uint32_t fq_thresh = 0U;
    SHE_TEST_ASSERT(she_floquet_qec_stabilize("honeycomb-xyz-01", 34001U, &fq_thresh) == 0 && fq_thresh >= 9940U, "Floquet QEC stabilizes honeycomb-xyz-01 round 34001 with >= 9940 bps threshold");
    SHE_TEST_ASSERT(she_floquet_qec_stabilize("corrupt-fault-lattice", 0U, &fq_thresh) != 0, "chaos: Floquet QEC traps corrupt/fault lattice or round=0");

    uint64_t ks_bw = 0ULL;
    SHE_TEST_ASSERT(she_kramers_shape_wave(1U, 1050U, &ks_bw) == 0 && ks_bw >= 12ULL, "Kramers Shaper shapes band 1 at n_milli=1050 with >= 12 THz bandwidth");
    SHE_TEST_ASSERT(she_kramers_shape_wave(99U, 100U, &ks_bw) != 0, "chaos: Kramers Shaper rejects out-of-range band or acausal dispersion index");

    char hk_hex[65] = {0};
    SHE_TEST_ASSERT(she_hott_univalent_prove("univalent-http-fsm", 34001ULL, hk_hex, sizeof(hk_hex)) == 0 && strlen(hk_hex) == 64, "HoTT Kernel proves univalent-http-fsm transport 34001 with 64-hex equivalence");
    SHE_TEST_ASSERT(she_hott_univalent_prove("incoherent-paradox-path", 0ULL, hk_hex, sizeof(hk_hex)) != 0, "chaos: HoTT Kernel blocks incoherent/paradox path or transport=0");

    uint64_t ym_bw = 0ULL;
    SHE_TEST_ASSERT(she_yang_mills_confine("su3-flux-tube-01", 3U, &ym_bw) == 0 && ym_bw >= 2400ULL, "Yang-Mills confines su3-flux-tube-01 rank 3 with >= 2400 Gbps");
    SHE_TEST_ASSERT(she_yang_mills_confine("unconfined-leak-flux", 1U, &ym_bw) != 0, "chaos: Yang-Mills traps unconfined/leak flux or rank < 2");

    uint64_t cs_ps = 0ULL;
    SHE_TEST_ASSERT(she_casimir_actuate_cavity(1U, 25U, &cs_ps) == 0 && cs_ps > 0ULL && cs_ps < 100ULL, "Casimir Switch actuates cavity 1 at 25nm in sub-100ps");
    SHE_TEST_ASSERT(she_casimir_actuate_cavity(99U, 999U, &cs_ps) != 0, "chaos: Casimir Switch rejects out-of-range cavity or gap");

    char tl_hex[65] = {0};
    SHE_TEST_ASSERT(she_topos_sheaf_glue("grothendieck-eu-01", 35001ULL, tl_hex, sizeof(tl_hex)) == 0 && strlen(tl_hex) == 64, "Topos Ledger glues grothendieck-eu-01 epoch 35001 with 64-hex digest");
    SHE_TEST_ASSERT(she_topos_sheaf_glue("fracture-inconsistent-site", 0ULL, tl_hex, sizeof(tl_hex)) != 0, "chaos: Topos Ledger blocks fracture/inconsistent site or epoch=0");

    uint64_t sn_bps = 0ULL;
    SHE_TEST_ASSERT(she_string_net_fuse("levin-wen-z2-01", 8U, &sn_bps) == 0 && sn_bps >= 4000000000000ULL, "String-Net fuses levin-wen-z2-01 rank 8 with >= 4 Tbps bandwidth");
    SHE_TEST_ASSERT(she_string_net_fuse("sever-untangled-rogue", 1U, &sn_bps) != 0, "chaos: String-Net traps sever/untangled strand or rank < 2");

    uint64_t bk_pkts = 0ULL;
    SHE_TEST_ASSERT(she_bekenstein_absorb(1U, 4096U, &bk_pkts) == 0 && bk_pkts >= 1000000ULL, "Bekenstein Buffer retains >= 1M pkts on ring 1 at 4096 bits");
    SHE_TEST_ASSERT(she_bekenstein_absorb(99U, 8U, &bk_pkts) != 0, "chaos: Bekenstein Buffer rejects out-of-range ring or sub-min entropy");

    char om_hex[65] = {0};
    SHE_TEST_ASSERT(she_omega_induct_prove("omega-fsm-induct", 36001ULL, om_hex, sizeof(om_hex)) == 0 && strlen(om_hex) == 64, "Omega Prover certifies omega-fsm-induct epoch 36001 with 64-hex cert");
    SHE_TEST_ASSERT(she_omega_induct_prove("paradox-undecidable-axiom", 0ULL, om_hex, sizeof(om_hex)) != 0, "chaos: Omega Prover blocks paradox/undecidable axiom or epoch=0");

    uint64_t mr_gbps = 0ULL;
    SHE_TEST_ASSERT(she_mera_renormalize("mera-ads-eu-01", 16U, &mr_gbps) == 0 && mr_gbps >= 9000ULL, "MERA Router renormalizes mera-ads-eu-01 depth 16 with >= 9000 Gbps");
    SHE_TEST_ASSERT(she_mera_renormalize("fracture-disentangled-rogue", 1U, &mr_gbps) != 0, "chaos: MERA Router traps fracture/disentangled tensor or depth < 2");

    uint64_t sa_mbps = 0ULL;
    SHE_TEST_ASSERT(she_schwinger_amplify(1U, 2400U, &sa_mbps) == 0 && sa_mbps >= 4000000ULL, "Schwinger Amp amplifies cavity 1 at 2400 kV/m with >= 4 Tbps gain");
    SHE_TEST_ASSERT(she_schwinger_amplify(99U, 10U, &sa_mbps) != 0, "chaos: Schwinger Amp rejects out-of-range cavity or sub-min E-field");

    char ml_hex[65] = {0};
    SHE_TEST_ASSERT(she_martinlof_check("pi-type-http-fsm", 37001ULL, ml_hex, sizeof(ml_hex)) == 0 && strlen(ml_hex) == 64, "Martin-Lof Kernel verifies pi-type-http-fsm epoch 37001 with 64-hex proof");
    SHE_TEST_ASSERT(she_martinlof_check("girard-type-in-type-paradox", 0ULL, ml_hex, sizeof(ml_hex)) != 0, "chaos: Martin-Lof Kernel traps Girard type-in-type paradox or epoch=0");

    uint64_t tq_gbps = 0ULL;
    SHE_TEST_ASSERT(she_tqft_cobordism_glue("atiyah-segal-g2-eu", 4U, &tq_gbps) == 0 && tq_gbps >= 12600ULL, "TQFT Cobordism glues atiyah-segal-g2-eu genus 4 with >= 12600 Gbps");
    SHE_TEST_ASSERT(she_tqft_cobordism_glue("torn-singular-rogue", 0U, &tq_gbps) != 0, "chaos: TQFT Cobordism traps torn/singular manifold or genus=0");

    uint64_t sn_inv = 0ULL;
    SHE_TEST_ASSERT(she_symplectic_conserve(6U, 4096U, &sn_inv) == 0 && sn_inv >= 8000000000ULL, "Symplectic Noether conserves dim 6 flux 4096 with >= 8 Tbps invariant");
    SHE_TEST_ASSERT(she_symplectic_conserve(3U, 10U, &sn_inv) != 0, "chaos: Symplectic Noether rejects odd manifold dim or sub-min flux quanta");

    char cm_hex[65] = {0};
    SHE_TEST_ASSERT(she_cubical_modal_prove("flat-box-http-fsm", 38001ULL, cm_hex, sizeof(cm_hex)) == 0 && strlen(cm_hex) == 64, "Cubical Modal proves flat-box-http-fsm epoch 38001 with 64-hex proof");
    SHE_TEST_ASSERT(she_cubical_modal_prove("nonkan-incoherent-paradox", 0ULL, cm_hex, sizeof(cm_hex)) != 0, "chaos: Cubical Modal blocks nonkan/incoherent modality or epoch=0");

    uint64_t ss_gbps = 0ULL;
    SHE_TEST_ASSERT(she_segal_space_route("segal-kan-inf-01", 8U, &ss_gbps) == 0 && ss_gbps >= 16800ULL, "Segal Space routes segal-kan-inf-01 dim 8 with >= 16800 Gbps");
    SHE_TEST_ASSERT(she_segal_space_route("nonkan-fractured-rogue", 0U, &ss_gbps) != 0, "chaos: Segal Space traps nonkan/fractured groupoid or dim=0");

    uint64_t lb_mpps = 0ULL;
    SHE_TEST_ASSERT(she_landauer_switch(1U, 12U, &lb_mpps) == 0 && lb_mpps >= 2000ULL, "Landauer Buf switches gate 1 at 12 pJ with >= 2000 Mpps ballistic rate");
    SHE_TEST_ASSERT(she_landauer_switch(99U, 0U, &lb_mpps) != 0, "chaos: Landauer Buf rejects out-of-range gate or zero entropy_pj");

    char bg_hex[65] = {0};
    SHE_TEST_ASSERT(she_bisim_guard_prove("later-http-stream", 39001ULL, bg_hex, sizeof(bg_hex)) == 0 && strlen(bg_hex) == 64, "Bisim Guard proves later-http-stream epoch 39001 with 64-hex proof");
    SHE_TEST_ASSERT(she_bisim_guard_prove("unguarded-divergent-paradox", 0ULL, bg_hex, sizeof(bg_hex)) != 0, "chaos: Bisim Guard blocks unguarded/divergent stream or epoch=0");

    uint64_t or_gbps = 0ULL;
    SHE_TEST_ASSERT(she_operad_route("dendroid-inf-01", 12U, &or_gbps) == 0 && or_gbps >= 20000ULL, "Operad Router routes dendroid-inf-01 arity 12 with >= 20000 Gbps");
    SHE_TEST_ASSERT(she_operad_route("nonkan-cyclic_err-rogue", 0U, &or_gbps) != 0, "chaos: Operad Router traps nonkan/cyclic_err operad or arity=0");

    uint64_t hp_mpps = 0ULL;
    SHE_TEST_ASSERT(she_hawking_balance(1U, 250U, &hp_mpps) == 0 && hp_mpps >= 2500ULL, "Hawking-Page balances horizon 1 at 250 mK with >= 2500 Mpps bulk throughput");
    SHE_TEST_ASSERT(she_hawking_balance(99U, 0U, &hp_mpps) != 0, "chaos: Hawking-Page rejects out-of-range horizon or zero temp_mk");

    char du_hex[65] = {0};
    SHE_TEST_ASSERT(she_directed_univalence_prove("segal-bicat-http", 40001ULL, du_hex, sizeof(du_hex)) == 0 && strlen(du_hex) == 64, "Directed Univ proves segal-bicat-http epoch 40001 with 64-hex proof");
    SHE_TEST_ASSERT(she_directed_univalence_prove("nonmonotone-cycle-paradox", 0ULL, du_hex, sizeof(du_hex)) != 0, "chaos: Directed Univ blocks nonmonotone/cycle functor or epoch=0");

    uint64_t ds_gbps = 0ULL;
    SHE_TEST_ASSERT(she_derived_stack_route("etale-derived-01", 12U, &ds_gbps) == 0 && ds_gbps >= 30000ULL, "Derived Stack routes etale-derived-01 dim 12 with >= 30000 Gbps");
    SHE_TEST_ASSERT(she_derived_stack_route("nondescent-singular-rogue", 0U, &ds_gbps) != 0, "chaos: Derived Stack traps nondescent/singular stack or dim=0");

    uint64_t kb_mpps = 0ULL;
    SHE_TEST_ASSERT(she_keldysh_buffer(1U, 120U, &kb_mpps) == 0 && kb_mpps >= 2800ULL, "Keldysh Buf buffers contour 1 at 120 fJ with >= 2800 Mpps zero-action rate");
    SHE_TEST_ASSERT(she_keldysh_buffer(99U, 0U, &kb_mpps) != 0, "chaos: Keldysh Buf rejects out-of-range contour or zero action_fj");

    char sd_hex[65] = {0};
    SHE_TEST_ASSERT(she_synthetic_diff_prove("kock-lawvere-http", 41001ULL, sd_hex, sizeof(sd_hex)) == 0 && strlen(sd_hex) == 64, "Synthetic Diff proves kock-lawvere-http epoch 41001 with 64-hex proof");
    SHE_TEST_ASSERT(she_synthetic_diff_prove("nonnilpotent-torsion-paradox", 0ULL, sd_hex, sizeof(sd_hex)) != 0, "chaos: Synthetic Diff blocks nonnilpotent/torsion sheaf or epoch=0");
}

static void test_auth_and_vhost_hardening(void) {
    she_server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    strcpy(cfg.bind_ip, "127.0.0.1");
    cfg.port = 18999;
    strcpy(cfg.document_root, "./www");
    cfg.max_connections = 64;
    cfg.keepalive_timeout_sec = 15;
    cfg.read_timeout_sec = 10;
    strcpy(cfg.server_tag, "SHE-Test/1.0");
    cfg.auth_enabled = 1;
    strcpy(cfg.auth_path, "/secure/");
    strcpy(cfg.auth_user, "unituser");
    strcpy(cfg.auth_pass, "unitpass12345");
    cfg.vhost_enabled = 1;
    strcpy(cfg.vhost_map, "slash.local:./www/secure/,dot.local:./www/secure/.,priv.local:./www/private,tagged.local:./www/docs:auth");

    she_server_t *srv = (she_server_t *)calloc(1, sizeof(she_server_t));
    SHE_TEST_ASSERT(srv != NULL, "allocate mock server for auth/vhost unit tests");
    srv->config = cfg;
    srv->is_running = 1;
    she_plugins_init(srv);
    she_plugins_register(srv, mod_vhost_plugin_init());
    she_plugins_register(srv, mod_auth_plugin_init());
    she_plugins_register(srv, mod_status_plugin_init());
    she_plugins_register(srv, mod_metrics_plugin_init());
    she_plugins_register(srv, mod_cloud_mesh_plugin_init());
    she_plugins_register(srv, mod_tc_flower_plugin_init());

    const char *protected_reqs[] = {
        "GET / HTTP/1.1\r\nHost: slash.local\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: dot.local\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: priv.local\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: tagged.local\r\n\r\n",
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n",
        "GET /server-status HTTP/1.1\r\nHost: localhost\r\n\r\n",
        "GET /tc-status HTTP/1.1\r\nHost: localhost\r\n\r\n",
        "GET /tc/rule HTTP/1.1\r\nHost: localhost\r\n\r\n",
        "GET /mesh/announce HTTP/1.1\r\nHost: localhost\r\n\r\n",
        "GET /synthetic-diff/prove HTTP/1.1\r\nHost: localhost\r\n\r\n"
    };

    for (size_t i = 0; i < sizeof(protected_reqs) / sizeof(protected_reqs[0]); i++) {
        she_connection_t *con = she_connection_init(-1, NULL);
        size_t hlen = 0;
        SHE_TEST_ASSERT(she_http_request_parse(&con->request, protected_reqs[i], strlen(protected_reqs[i]), &hlen) == 1, "parse protected unit request");
        she_plugins_call_handle_uri_clean(srv, con);
        she_handler_t res = she_plugins_call_handle_subrequest_start(srv, con);
        SHE_TEST_ASSERT(res == SHE_HANDLER_FINISHED && con->http_status == 401, "protected vhost/status/action returns 401");
        she_connection_free(con);
    }

    /* Public Kubernetes health probe must stay 200 without auth */
    {
        she_connection_t *con = she_connection_init(-1, NULL);
        size_t hlen = 0;
        const char *hz = "GET /cloud-mesh/healthz HTTP/1.1\r\nHost: localhost\r\n\r\n";
        SHE_TEST_ASSERT(she_http_request_parse(&con->request, hz, strlen(hz), &hlen) == 1, "parse healthz request");
        she_plugins_call_handle_uri_clean(srv, con);
        she_handler_t res = she_plugins_call_handle_subrequest_start(srv, con);
        SHE_TEST_ASSERT(res == SHE_HANDLER_FINISHED && con->http_status == 200, "cloud-mesh healthz stays public 200");
        she_connection_free(con);
    }

    /* auth.mtls-allow must remain fail-closed over plaintext, and grant on verified mTLS with ssl.verify-client>=2 */
    {
        srv->config.ssl_verify_client = 2;
        srv->config.auth_mtls_allow = 1;

        she_connection_t *plain_con = she_connection_init(-1, NULL);
        plain_con->is_tls = 0;
        plain_con->mtls_verified = 1;
        size_t hlen = 0;
        const char *mreq = "GET /server-status HTTP/1.1\r\nHost: localhost\r\n\r\n";
        SHE_TEST_ASSERT(she_http_request_parse(&plain_con->request, mreq, strlen(mreq), &hlen) == 1, "parse mtls-allow plaintext req");
        she_handler_t res_p = she_plugins_call_handle_subrequest_start(srv, plain_con);
        SHE_TEST_ASSERT(res_p == SHE_HANDLER_FINISHED && plain_con->http_status == 401,
                        "auth.mtls-allow ignores mtls_verified on non-TLS connection");
        she_connection_free(plain_con);

        she_connection_t *tls_con = she_connection_init(-1, NULL);
        tls_con->is_tls = 1;
        tls_con->mtls_verified = 1;
        SHE_TEST_ASSERT(she_http_request_parse(&tls_con->request, mreq, strlen(mreq), &hlen) == 1, "parse mtls-allow TLS req");
        she_handler_t res_t = she_plugins_call_handle_subrequest_start(srv, tls_con);
        SHE_TEST_ASSERT(res_t == SHE_HANDLER_FINISHED && tls_con->http_status == 200 && tls_con->auth_verified == 1,
                        "auth.mtls-allow grants access when TLS client cert verified under ssl.verify-client=2");
        she_connection_free(tls_con);
    }

    she_plugins_cleanup(srv);
    free(srv);
}

static void test_ssl_configuration_validation(void) {
    she_server_t *srv = (she_server_t *)calloc(1, sizeof(she_server_t));
    SHE_TEST_ASSERT(srv != NULL, "allocate mock server for mod_ssl unit test");
    she_plugins_init(srv);
    she_plugins_register(srv, mod_ssl_plugin_init());

    she_server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.ssl_enabled = 0;
    SHE_TEST_ASSERT(she_ssl_configure(&cfg) == 0 && she_ssl_is_ready() == 0,
                    "she_ssl_configure leaves TLS unready when ssl_enabled=0");

    cfg.ssl_enabled = 1;
    cfg.ssl_tls_port = 18443;
    strcpy(cfg.ssl_cert_file, "/nonexistent/she_missing_cert.pem");
    strcpy(cfg.ssl_key_file, "/nonexistent/she_missing_key.pem");
    SHE_TEST_ASSERT(she_ssl_configure(&cfg) != 0 && she_ssl_is_ready() == 0,
                    "she_ssl_configure fails cleanly when cert/key files are missing");

    /* she_ssl_reload must fail cleanly on invalid cert/CRL paths without crashing */
    SSL_CTX *ctx_before = she_ssl_get_context();
    SHE_TEST_ASSERT(ctx_before != NULL, "OpenSSL base SSL_CTX exists before reload check");
    SHE_TEST_ASSERT(she_ssl_reload(&cfg) != 0 && she_ssl_get_context() == ctx_before,
                    "she_ssl_reload rolls back cleanly and preserves previous SSL_CTX on invalid cert");

    she_plugins_cleanup(srv);
    free(srv);
}

static void test_proxy_chunked_decoder(void) {
    she_buffer_t *out = she_buffer_init_size(256);
    SHE_TEST_ASSERT(out != NULL, "allocate chunked decoder output buffer");

    /* 1. Multi-chunk payload with chunk extension, embedded '0\r\n\r\n', and trailer */
    const char *chunk_ok =
        "5;ext=1\r\nhello\r\n"
        "b\r\n 0\r\n\r\nworld\r\n"
        "0\r\n"
        "X-Checksum: abc123\r\n"
        "\r\n";
    int rc_ok = she_proxy_decode_chunked(chunk_ok, strlen(chunk_ok), out, 4096);
    SHE_TEST_ASSERT(rc_ok == 1, "valid multi-chunk + extension + embedded 0\\r\\n\\r\\n + trailer decodes completely");
    SHE_TEST_ASSERT(she_buffer_len(out) == 16 &&
                    memcmp(she_buffer_cstr(out), "hello 0\r\n\r\nworld", 16) == 0,
                    "decoded chunked bytes match exact expected payload");

    /* 2. Truncated chunk returns 0 (need more bytes) */
    const char *chunk_inc = "6\r\nabc";
    SHE_TEST_ASSERT(she_proxy_decode_chunked(chunk_inc, strlen(chunk_inc), out, 4096) == 0,
                    "truncated chunk returns incomplete (0)");

    /* 3. Embedded 0\r\n\r\n without terminating zero-chunk returns 0, NOT 1 */
    const char *chunk_emb_inc = "7\r\n0\r\n\r\nxy";
    SHE_TEST_ASSERT(she_proxy_decode_chunked(chunk_emb_inc, strlen(chunk_emb_inc), out, 4096) == 0,
                    "embedded 0\\r\\n\\r\\n inside data chunk does not prematurely complete decoding");

    /* 4. Invalid hex size or bad CRLF delimiter rejected with -1 */
    const char *chunk_bad_hex = "ZZ\r\nab\r\n0\r\n\r\n";
    SHE_TEST_ASSERT(she_proxy_decode_chunked(chunk_bad_hex, strlen(chunk_bad_hex), out, 4096) == -1,
                    "invalid hex chunk size rejected with -1");
    const char *chunk_bad_crlf = "3\r\nabcXX0\r\n\r\n";
    SHE_TEST_ASSERT(she_proxy_decode_chunked(chunk_bad_crlf, strlen(chunk_bad_crlf), out, 4096) == -1,
                    "missing CRLF after chunk payload rejected with -1");

    /* 5. Oversized chunk exceeds max_bytes -> rejected with -1 */
    const char *chunk_big = "10\r\n0123456789abcdef\r\n0\r\n\r\n";
    SHE_TEST_ASSERT(she_proxy_decode_chunked(chunk_big, strlen(chunk_big), out, 8) == -1,
                    "chunk exceeding max_bytes rejected with -1");

    /* 6. Empty zero-chunk with no trailers decodes cleanly to length 0 */
    const char *chunk_empty = "0\r\n\r\n";
    SHE_TEST_ASSERT(she_proxy_decode_chunked(chunk_empty, strlen(chunk_empty), out, 4096) == 1 &&
                    she_buffer_len(out) == 0,
                    "empty zero-chunk decodes to 0-byte payload");

    she_buffer_free(out);
}

static void test_proxy_backend_list_parser(void) {
    she_proxy_backend_spec_t specs[4];
    int n = she_proxy_parse_backend_list(
        " 127.0.0.1:9001 , , http://localhost:9002/api , [::1]:9003 , bad_port:99999 ",
        specs, 4);
    SHE_TEST_ASSERT(n == 3, "backend list parser skips empty/invalid entries and parses 3 valid targets");
    SHE_TEST_ASSERT(strcmp(specs[0].host, "127.0.0.1") == 0 && strcmp(specs[0].port, "9001") == 0 &&
                    strcmp(specs[0].addr, "127.0.0.1:9001") == 0,
                    "parses IPv4:port backend cleanly");
    SHE_TEST_ASSERT(strcmp(specs[1].host, "localhost") == 0 && strcmp(specs[1].port, "9002") == 0 &&
                    strcmp(specs[1].addr, "localhost:9002") == 0,
                    "strips http:// prefix and path from backend spec");
    SHE_TEST_ASSERT(strcmp(specs[2].host, "::1") == 0 && strcmp(specs[2].port, "9003") == 0 &&
                    strcmp(specs[2].addr, "[::1]:9003") == 0,
                    "preserves bracketed IPv6 formatting in addr");
    SHE_TEST_ASSERT(she_proxy_parse_backend_list("", specs, 4) == 0,
                    "empty backend list returns 0 entries");
    SHE_TEST_ASSERT(she_proxy_parse_backend_list("127.0.0.1:1,127.0.0.1:2", specs, 1) == 1,
                    "backend list parser respects max_out bound");
}

static void test_etag_and_conditional_caching(void) {
    char etag[96] = {0};
    she_format_etag(0x1234ULL, 512ULL, (time_t)1700000000, etag, sizeof(etag));
    SHE_TEST_ASSERT(strcmp(etag, "\"1234-200-6553f100\"") == 0,
                    "she_format_etag formats quoted hex inode-size-mtime validator");

    SHE_TEST_ASSERT(she_etag_matches(etag, etag) == 1, "exact ETag matches");
    SHE_TEST_ASSERT(she_etag_matches("*", etag) == 1, "wildcard * matches any ETag");
    SHE_TEST_ASSERT(she_etag_matches("W/\"1234-200-6553f100\"", etag) == 1,
                    "weak W/ ETag matches per RFC 9110 weak comparison");
    SHE_TEST_ASSERT(she_etag_matches("\"other\", \"a,b\", W/\"1234-200-6553f100\"", etag) == 1,
                    "comma-separated list with quoted comma matches target ETag");
    SHE_TEST_ASSERT(she_etag_matches("\"different-etag\"", etag) == 0,
                    "mismatched ETag does not match");

    char http_date[64] = {0};
    time_t t_base = (time_t)1700000000;
    struct tm tm;
    gmtime_r(&t_base, &tm);
    strftime(http_date, sizeof(http_date), "%a, %d %b %Y %H:%M:%S GMT", &tm);
    SHE_TEST_ASSERT(she_ims_not_modified(http_date, t_base) == 1,
                    "If-Modified-Since equal to file mtime returns not modified (1)");
    SHE_TEST_ASSERT(she_ims_not_modified(http_date, t_base - 10) == 1,
                    "If-Modified-Since newer than file mtime returns not modified (1)");
    SHE_TEST_ASSERT(she_ims_not_modified(http_date, t_base + 1) == 0,
                    "If-Modified-Since older than file mtime returns modified (0)");
    SHE_TEST_ASSERT(she_ims_not_modified("not-a-valid-date", t_base) == 0,
                    "malformed If-Modified-Since safely returns 0");
}

static void test_fastcgi_backend_list_parser(void) {
    she_fcgi_backend_spec_t specs[4];
    int n = she_fastcgi_parse_backend_list(
        " 127.0.0.1:9000 , , fastcgi://localhost:9001/php , tcp://10.0.0.2 , [::1]:9003 , bad:99999 ",
        specs, 4);
    SHE_TEST_ASSERT(n == 4, "FastCGI backend list parser skips empty/invalid entries and parses 4 valid targets");
    SHE_TEST_ASSERT(strcmp(specs[0].host, "127.0.0.1") == 0 && strcmp(specs[0].port, "9000") == 0 &&
                    strcmp(specs[0].addr, "127.0.0.1:9000") == 0,
                    "parses IPv4:port FastCGI backend cleanly");
    SHE_TEST_ASSERT(strcmp(specs[1].host, "localhost") == 0 && strcmp(specs[1].port, "9001") == 0 &&
                    strcmp(specs[1].addr, "localhost:9001") == 0,
                    "strips fastcgi:// prefix and path from FastCGI backend spec");
    SHE_TEST_ASSERT(strcmp(specs[2].host, "10.0.0.2") == 0 && strcmp(specs[2].port, "9000") == 0 &&
                    strcmp(specs[2].addr, "10.0.0.2:9000") == 0,
                    "strips tcp:// prefix and applies default FastCGI port 9000");
    SHE_TEST_ASSERT(strcmp(specs[3].host, "::1") == 0 && strcmp(specs[3].port, "9003") == 0 &&
                    strcmp(specs[3].addr, "[::1]:9003") == 0,
                    "preserves bracketed IPv6 formatting in FastCGI backend addr");
    SHE_TEST_ASSERT(she_fastcgi_parse_backend_list("", specs, 4) == 0,
                    "empty FastCGI backend list returns 0 entries");
    SHE_TEST_ASSERT(she_fastcgi_parse_backend_list("127.0.0.1:9000,127.0.0.1:9001", specs, 1) == 1,
                    "FastCGI backend list parser respects max_out bound");
}

static void test_if_range_and_deflate_qvalue(void) {
    char etag[96] = {0};
    time_t t_base = (time_t)1700000000;
    she_format_etag(0x42ULL, 1024ULL, t_base, etag, sizeof(etag));

    char http_date[64] = {0};
    struct tm tm;
    gmtime_r(&t_base, &tm);
    strftime(http_date, sizeof(http_date), "%a, %d %b %Y %H:%M:%S GMT", &tm);

    char weak_etag[128] = {0};
    snprintf(weak_etag, sizeof(weak_etag), "W/%s", etag);

    SHE_TEST_ASSERT(she_if_range_matches(etag, etag, t_base) == 1,
                    "If-Range matches exact strong ETag");
    SHE_TEST_ASSERT(she_if_range_matches(weak_etag, etag, t_base) == 0,
                    "If-Range rejects weak W/ ETag per RFC 9110 §13.1.5");
    SHE_TEST_ASSERT(she_if_range_matches("\"other\"", etag, t_base) == 0,
                    "If-Range rejects mismatched ETag");
    SHE_TEST_ASSERT(she_if_range_matches(http_date, etag, t_base) == 1,
                    "If-Range matches exact IMF-fixdate");
    SHE_TEST_ASSERT(she_if_range_matches(http_date, etag, t_base + 1) == 0,
                    "If-Range rejects differing mtime date");
    SHE_TEST_ASSERT(she_if_range_matches("not-a-date", etag, t_base) == 0,
                    "If-Range safely rejects malformed date");

    SHE_TEST_ASSERT(she_deflate_accepts_gzip("gzip") == 1,
                    "Accept-Encoding: gzip accepted");
    SHE_TEST_ASSERT(she_deflate_accepts_gzip("GZIP") == 1,
                    "Accept-Encoding: GZIP accepted case-insensitively");
    SHE_TEST_ASSERT(she_deflate_accepts_gzip("deflate, gzip;q=0.8") == 1,
                    "Accept-Encoding: deflate, gzip;q=0.8 accepted");
    SHE_TEST_ASSERT(she_deflate_accepts_gzip("gzip;q=0") == 0,
                    "Accept-Encoding: gzip;q=0 rejected");
    SHE_TEST_ASSERT(she_deflate_accepts_gzip("gzip;q=0.000") == 0,
                    "Accept-Encoding: gzip;q=0.000 rejected");
    SHE_TEST_ASSERT(she_deflate_accepts_gzip("br, *;q=0") == 0,
                    "Accept-Encoding: br, *;q=0 rejects gzip");
    SHE_TEST_ASSERT(she_deflate_accepts_gzip("br, *;q=0.5") == 1,
                    "Accept-Encoding: br, *;q=0.5 accepts gzip via wildcard");
    SHE_TEST_ASSERT(she_deflate_accepts_gzip("mygzip") == 0,
                    "Accept-Encoding: mygzip does not false-match gzip token");
    SHE_TEST_ASSERT(she_deflate_accepts_gzip("gzip;q=1, *;q=0") == 1,
                    "Accept-Encoding: explicit gzip;q=1 overrides wildcard *;q=0");
}

static void test_unix_socket_backend_parsers(void) {
    she_proxy_backend_spec_t pspecs[4];
    int pn = she_proxy_parse_backend_list(
        " unix:/run/app.sock , unix:///tmp/api.sock , unix:relative.sock , 127.0.0.1:8080 ",
        pspecs, 4);
    SHE_TEST_ASSERT(pn == 3, "proxy parser accepts absolute unix: / unix:/// sockets and skips relative path");
    SHE_TEST_ASSERT(strcmp(pspecs[0].host, "unix:/run/app.sock") == 0 &&
                    strcmp(pspecs[0].port, "unix") == 0 &&
                    strcmp(pspecs[0].addr, "unix:/run/app.sock") == 0,
                    "proxy parser normalizes unix:/run/app.sock");
    SHE_TEST_ASSERT(strcmp(pspecs[1].host, "unix:/tmp/api.sock") == 0 &&
                    strcmp(pspecs[1].addr, "unix:/tmp/api.sock") == 0,
                    "proxy parser collapses unix:///tmp/api.sock to unix:/tmp/api.sock");
    SHE_TEST_ASSERT(strcmp(pspecs[2].addr, "127.0.0.1:8080") == 0,
                    "proxy parser mixes unix: and TCP backends in one list");

    she_fcgi_backend_spec_t fspecs[4];
    int fn = she_fastcgi_parse_backend_list(
        " unix:/run/php/php-fpm.sock , unix:///tmp/fcgi.sock , unix:bad.sock , [::1]:9000 ",
        fspecs, 4);
    SHE_TEST_ASSERT(fn == 3, "FastCGI parser accepts absolute unix: / unix:/// sockets and skips relative path");
    SHE_TEST_ASSERT(strcmp(fspecs[0].host, "unix:/run/php/php-fpm.sock") == 0 &&
                    strcmp(fspecs[0].port, "unix") == 0 &&
                    strcmp(fspecs[0].addr, "unix:/run/php/php-fpm.sock") == 0,
                    "FastCGI parser normalizes unix:/run/php/php-fpm.sock");
    SHE_TEST_ASSERT(strcmp(fspecs[1].addr, "unix:/tmp/fcgi.sock") == 0,
                    "FastCGI parser collapses unix:///tmp/fcgi.sock");
    SHE_TEST_ASSERT(strcmp(fspecs[2].addr, "[::1]:9000") == 0,
                    "FastCGI parser mixes unix: and IPv6 TCP backends");
}

static void test_if_match_and_ius_preconditions(void) {
    char etag[96] = {0};
    time_t t_base = (time_t)1700000000;
    she_format_etag(0x99ULL, 256ULL, t_base, etag, sizeof(etag));
    char weak_etag[128] = {0};
    snprintf(weak_etag, sizeof(weak_etag), "W/%s", etag);

    SHE_TEST_ASSERT(she_etag_matches_strong(etag, etag) == 1,
                    "If-Match strong comparison matches identical strong ETag");
    SHE_TEST_ASSERT(she_etag_matches_strong(weak_etag, etag) == 0,
                    "If-Match strong comparison rejects weak W/ ETag");
    SHE_TEST_ASSERT(she_etag_matches_strong(etag, weak_etag) == 0,
                    "If-Match strong comparison rejects weak target ETag");
    SHE_TEST_ASSERT(she_etag_matches_strong("*", etag) == 1,
                    "If-Match wildcard * matches strong ETag");
    char list_hdr[256] = {0};
    snprintf(list_hdr, sizeof(list_hdr), "\"other\", %s, %s", weak_etag, etag);
    SHE_TEST_ASSERT(she_etag_matches_strong(list_hdr, etag) == 1,
                    "If-Match matches strong ETag inside comma-separated list");
    SHE_TEST_ASSERT(she_etag_matches_strong("\"stale\"", etag) == 0,
                    "If-Match rejects mismatched ETag");

    char d_eq[64] = {0}, d_old[64] = {0}, d_new[64] = {0};
    struct tm tm;
    gmtime_r(&t_base, &tm);
    strftime(d_eq, sizeof(d_eq), "%a, %d %b %Y %H:%M:%S GMT", &tm);
    time_t t_old = t_base - 60, t_new = t_base + 60;
    gmtime_r(&t_old, &tm);
    strftime(d_old, sizeof(d_old), "%a, %d %b %Y %H:%M:%S GMT", &tm);
    gmtime_r(&t_new, &tm);
    strftime(d_new, sizeof(d_new), "%a, %d %b %Y %H:%M:%S GMT", &tm);

    SHE_TEST_ASSERT(she_ius_precondition_ok(d_eq, t_base) == 1,
                    "If-Unmodified-Since passes when mtime equals date");
    SHE_TEST_ASSERT(she_ius_precondition_ok(d_new, t_base) == 1,
                    "If-Unmodified-Since passes when mtime is older than date");
    SHE_TEST_ASSERT(she_ius_precondition_ok(d_old, t_base) == 0,
                    "If-Unmodified-Since fails (412) when mtime is newer than date");
    SHE_TEST_ASSERT(she_ius_precondition_ok("bad-date", t_base) == 1,
                    "If-Unmodified-Since ignores malformed date per RFC 9110 §13.1.4");
}

static void test_http_parser_smuggling_and_rfc_hardening(void) {
    she_http_request_t req;
    she_http_request_init(&req);
    size_t hlen = 0;

    const char *r_nul = "GET /file%00.html HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    SHE_TEST_ASSERT(she_http_request_parse(&req, r_nul, strlen(r_nul), &hlen) == -1,
                    "parser rejects percent-encoded NUL byte (%00) in URI");

    she_http_request_reset(&req);
    const char *r_ctl = "GET /file%0aevil HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    SHE_TEST_ASSERT(she_http_request_parse(&req, r_ctl, strlen(r_ctl), &hlen) == -1,
                    "parser rejects percent-encoded control character (%0a) in URI");

    she_http_request_reset(&req);
    const char *r_ver = "GET / HTTP/1.1GARBAGE\r\nHost: 127.0.0.1\r\n\r\n";
    SHE_TEST_ASSERT(she_http_request_parse(&req, r_ver, strlen(r_ver), &hlen) == -1,
                    "parser rejects HTTP version with trailing garbage");

    she_http_request_reset(&req);
    const char *r_dup_host = "GET / HTTP/1.1\r\nHost: a.local\r\nHost: b.local\r\n\r\n";
    SHE_TEST_ASSERT(she_http_request_parse(&req, r_dup_host, strlen(r_dup_host), &hlen) == -1,
                    "parser rejects duplicate Host headers per RFC 9112 §3.2");

    she_http_request_reset(&req);
    const char *r_conn_close = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: upgrade, close\r\n\r\n";
    SHE_TEST_ASSERT(she_http_request_parse(&req, r_conn_close, strlen(r_conn_close), &hlen) == 1 &&
                    req.keep_alive == 0,
                    "parser honors close token in comma-separated Connection header");

    she_http_request_reset(&req);
    const char *r_conn_ka = "GET / HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: upgrade, keep-alive\r\n\r\n";
    SHE_TEST_ASSERT(she_http_request_parse(&req, r_conn_ka, strlen(r_conn_ka), &hlen) == 1 &&
                    req.keep_alive == 1,
                    "parser honors keep-alive token on HTTP/1.0");

    she_http_request_free(&req);
}

static void test_security_host_suffix_uri_encoding_and_hsts(void) {
    she_security_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.enable_security_headers = 1;
    cfg.strict_host_check = 1;
    cfg.block_smuggling = 1;
    snprintf(cfg.allowed_host_suffix, sizeof(cfg.allowed_host_suffix), "local");

    she_security_t *sec = she_security_init(&cfg);
    SHE_TEST_ASSERT(sec != NULL, "init security context with allowed_host_suffix=local");

    /* Host suffix boundary enforcement (exact match or .suffix, with optional :port and bracketed IPv6) */
    SHE_TEST_ASSERT(she_security_validate_host(sec, "local") == 1,
                    "allow exact allowed_host_suffix match 'local'");
    SHE_TEST_ASSERT(she_security_validate_host(sec, "api.local") == 1,
                    "allow subdomain match 'api.local'");
    SHE_TEST_ASSERT(she_security_validate_host(sec, "api.local:8899") == 1,
                    "allow subdomain with port 'api.local:8899'");
    SHE_TEST_ASSERT(she_security_validate_host(sec, "[local]:8899") == 1,
                    "allow bracketed host matching suffix '[local]:8899'");
    SHE_TEST_ASSERT(she_security_validate_host(sec, "evil.com") == 0,
                    "reject unrelated host 'evil.com'");
    SHE_TEST_ASSERT(she_security_validate_host(sec, "fakelocal") == 0,
                    "reject non-boundary suffix spoof 'fakelocal'");
    SHE_TEST_ASSERT(she_security_validate_host(sec, "local.evil.com") == 0,
                    "reject prefix spoof 'local.evil.com'");

    /* Percent-encoded traversal & query/fragment injection */
    SHE_TEST_ASSERT(she_security_validate_uri("/%2e%2e/etc/passwd") == 0,
                    "reject percent-encoded dot-dot traversal /%2e%2e/etc/passwd");
    SHE_TEST_ASSERT(she_security_validate_uri("/a/..%2fb") == 0,
                    "reject percent-encoded slash traversal /a/..%2fb");
    SHE_TEST_ASSERT(she_security_validate_uri("/a/..%5cb") == 0,
                    "reject percent-encoded backslash traversal /a/..%5cb");
    SHE_TEST_ASSERT(she_security_validate_uri("/ok?x=%00") == 0,
                    "reject encoded NUL byte in query string");
    SHE_TEST_ASSERT(she_security_validate_uri("/..foo") == 1,
                    "allow legitimate filename starting with '..' (/..foo)");
    SHE_TEST_ASSERT(she_security_validate_uri("/docs/index.html?a=1") == 1,
                    "allow normal path with query string");

    /* RFC 6797 HSTS emitted strictly over TLS */
    she_connection_t *c_plain = she_connection_init(-1, NULL);
    SHE_TEST_ASSERT(c_plain != NULL, "init plaintext connection for HSTS check");
    c_plain->is_tls = 0;
    she_security_append_headers(sec, c_plain);
    SHE_TEST_ASSERT(strstr(she_buffer_cstr(c_plain->response_headers), "X-Content-Type-Options: nosniff") != NULL &&
                    strstr(she_buffer_cstr(c_plain->response_headers), "Strict-Transport-Security:") == NULL,
                    "plaintext response includes nosniff and omits HSTS");
    she_connection_free(c_plain);

    she_connection_t *c_tls = she_connection_init(-1, NULL);
    SHE_TEST_ASSERT(c_tls != NULL, "init TLS connection for HSTS check");
    c_tls->is_tls = 1;
    she_security_append_headers(sec, c_tls);
    SHE_TEST_ASSERT(strstr(she_buffer_cstr(c_tls->response_headers),
                           "Strict-Transport-Security: max-age=31536000; includeSubDomains") != NULL,
                    "TLS response emits RFC 6797 Strict-Transport-Security header");
    she_connection_free(c_tls);

    she_security_free(sec);
}

static void test_ipv6_addressing_and_host_validation(void) {
    she_security_t *sec = she_security_init(NULL);
    SHE_TEST_ASSERT(sec != NULL, "init security context for IPv6 host check");
    SHE_TEST_ASSERT(she_security_validate_host(sec, "[::1]:8899") == 1,
                    "allow bracketed IPv6 loopback Host header");
    SHE_TEST_ASSERT(she_security_validate_host(sec, "[2001:db8::1]") == 1,
                    "allow bracketed IPv6 Host header");
    she_security_free(sec);

    struct sockaddr_storage ss6;
    memset(&ss6, 0, sizeof(ss6));
    struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ss6;
    sin6->sin6_family = AF_INET6;
    sin6->sin6_port = htons(51234);
    inet_pton(AF_INET6, "::1", &sin6->sin6_addr);
    she_connection_t *c6 = she_connection_init(-1, &ss6);
    SHE_TEST_ASSERT(c6 != NULL && strcmp(c6->client_ip, "::1") == 0 && c6->client_port == 51234,
                    "format native IPv6 ::1 client address and port cleanly");
    she_connection_free(c6);

    struct sockaddr_storage ss_mapped;
    memset(&ss_mapped, 0, sizeof(ss_mapped));
    struct sockaddr_in6 *sin6m = (struct sockaddr_in6 *)&ss_mapped;
    sin6m->sin6_family = AF_INET6;
    sin6m->sin6_port = htons(51235);
    inet_pton(AF_INET6, "::ffff:127.0.0.1", &sin6m->sin6_addr);
    she_connection_t *cm = she_connection_init(-1, &ss_mapped);
    SHE_TEST_ASSERT(cm != NULL && strcmp(cm->client_ip, "127.0.0.1") == 0 && cm->client_port == 51235,
                    "normalize IPv4-mapped ::ffff:127.0.0.1 to 127.0.0.1");
    she_connection_free(cm);
}

static void collect_chunkqueue_bytes(const she_chunkqueue_t *cq, char *out, size_t max, size_t *out_len) {
    size_t total = 0;
    for (const she_chunk_t *c = cq ? cq->first : NULL; c != NULL; c = c->next) {
        if (c->type == SHE_CHUNK_TYPE_MEM && c->mem) {
            size_t clen = she_buffer_len(c->mem);
            if (total + clen <= max) {
                memcpy(out + total, she_buffer_cstr(c->mem), clen);
                total += clen;
            }
        }
    }
    *out_len = total;
}

static void test_websocket_rfc6455_and_shared_stats(void) {
    /* 1. Canonical RFC 6455 Section 4.2.2 test vector */
    char accept[64] = {0};
    SHE_TEST_ASSERT(she_websocket_compute_accept("dGhlIHNhbXBsZSBub25jZQ==", accept, sizeof(accept)) == 0 &&
                    strcmp(accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") == 0,
                    "RFC 6455 Sec-WebSocket-Accept vector matches canonical hash");

    she_server_t *srv = (she_server_t *)calloc(1, sizeof(she_server_t));
    SHE_TEST_ASSERT(srv != NULL, "allocate server for WebSocket & shared stats unit test");
    srv->config.workers = 2;

    she_shared_stats_t sh;
    memset(&sh, 0, sizeof(sh));
    g_she_shared_stats = &sh;
    g_she_worker_slot = 1;

    /* 2. Masked client text frame ('Hi') -> unmasked server text echo */
    she_connection_t *con = she_connection_init(-1, NULL);
    con->is_websocket = 1;
    con->keep_alive = 1;
    const uint8_t masked_hi[] = {0x81, 0x82, 0x12, 0x34, 0x56, 0x78, (uint8_t)('H' ^ 0x12), (uint8_t)('i' ^ 0x34)};
    she_buffer_append_string_len(con->read_buf, (const char *)masked_hi, sizeof(masked_hi));
    SHE_TEST_ASSERT(she_websocket_process_buffer(srv, con) == 1, "masked text frame decoded and echo queued");
    SHE_TEST_ASSERT(she_buffer_is_empty(con->read_buf) == 1, "consumed complete text frame from read_buf");
    char out_buf[64] = {0};
    size_t out_len = 0;
    collect_chunkqueue_bytes(con->write_queue, out_buf, sizeof(out_buf), &out_len);
    SHE_TEST_ASSERT(out_len == 4 && (uint8_t)out_buf[0] == 0x81 && (uint8_t)out_buf[1] == 0x02 &&
                    memcmp(out_buf + 2, "Hi", 2) == 0,
                    "server outputs unmasked RFC 6455 text echo frame");

    /* 3. Masked Ping ('ok') -> unmasked Pong ('ok') */
    she_chunkqueue_reset(con->write_queue);
    const uint8_t masked_ping[] = {0x89, 0x82, 0xAA, 0xBB, 0xCC, 0xDD, (uint8_t)('o' ^ 0xAA), (uint8_t)('k' ^ 0xBB)};
    she_buffer_append_string_len(con->read_buf, (const char *)masked_ping, sizeof(masked_ping));
    SHE_TEST_ASSERT(she_websocket_process_buffer(srv, con) == 1, "masked Ping generates Pong");
    collect_chunkqueue_bytes(con->write_queue, out_buf, sizeof(out_buf), &out_len);
    SHE_TEST_ASSERT(out_len == 4 && (uint8_t)out_buf[0] == 0x8A && (uint8_t)out_buf[1] == 0x02 &&
                    memcmp(out_buf + 2, "ok", 2) == 0,
                    "server outputs RFC 6455 Pong frame with matching payload");

    /* 4. Unmasked client frame rejected per RFC 6455 section 5.1 with 1002 Close */
    she_chunkqueue_reset(con->write_queue);
    const uint8_t unmasked_bad[] = {0x81, 0x02, 'n', 'o'};
    she_buffer_append_string_len(con->read_buf, (const char *)unmasked_bad, sizeof(unmasked_bad));
    SHE_TEST_ASSERT(she_websocket_process_buffer(srv, con) == -1 && con->keep_alive == 0,
                    "unmasked client frame rejected with rc=-1 and keep_alive=0");
    collect_chunkqueue_bytes(con->write_queue, out_buf, sizeof(out_buf), &out_len);
    SHE_TEST_ASSERT(out_len == 4 && (uint8_t)out_buf[0] == 0x88 && (uint8_t)out_buf[1] == 0x02 &&
                    (uint8_t)out_buf[2] == 0x03 && (uint8_t)out_buf[3] == 0xEA,
                    "unmasked client frame queues RFC 6455 Close 1002");

    /* 5. Shared-memory atomic snapshot check */
    she_stats_inc_ws_handshake(srv);
    she_server_stats_t snap;
    she_stats_snapshot(srv, &snap);
    SHE_TEST_ASSERT(snap.ws_frames_rx >= 2 && snap.ws_frames_tx >= 3 && snap.ws_handshakes == 1 && snap.ws_active_sessions == 1,
                    "shared-memory atomic telemetry snapshot aggregates WS counters");

    she_websocket_on_close(srv, con);
    she_stats_snapshot(srv, &snap);
    SHE_TEST_ASSERT(snap.ws_active_sessions == 0, "she_websocket_on_close decrements active WS sessions");

    g_she_shared_stats = NULL;
    g_she_worker_slot = 0;
    she_connection_free(con);
    free(srv);
}

static void test_fastcgi_protocol_and_cgi_parser(void) {
    /* 1. FCGI_PARAMS short (<128) and extended (>=128) name-value length encoding */
    she_buffer_t *pb = she_buffer_init_size(256);
    SHE_TEST_ASSERT(pb != NULL, "allocate buffer for FastCGI param encoding test");
    char long_val[140];
    memset(long_val, 'x', sizeof(long_val) - 1);
    long_val[sizeof(long_val) - 1] = '\0';

    SHE_TEST_ASSERT(she_fastcgi_encode_param(pb, "SCRIPT_NAME", "/fastcgi") == 0, "encode short FastCGI param");
    SHE_TEST_ASSERT(she_fastcgi_encode_param(pb, "X_LONG", long_val) == 0, "encode extended FastCGI param >=128 bytes");
    const uint8_t *pbytes = (const uint8_t *)she_buffer_cstr(pb);
    SHE_TEST_ASSERT(pbytes[0] == 11 && pbytes[1] == 8 && memcmp(pbytes + 2, "SCRIPT_NAME/fastcgi", 19) == 0,
                    "short FastCGI param wire format matches FastCGI 1.0 spec");
    /* Long value starts at offset 21: nameLen=6 (0x06), valLen=139 (0x8000008B) */
    SHE_TEST_ASSERT(pbytes[21] == 6 && (pbytes[22] & 0x80) != 0 && pbytes[25] == 139,
                    "extended FastCGI >=128B length uses 31-bit MSB flag encoding");
    she_buffer_free(pb);

    /* 2. Full FastCGI 1.0 client stream serialization + Authorization credential stripping */
    she_server_t *srv = (she_server_t *)calloc(1, sizeof(she_server_t));
    SHE_TEST_ASSERT(srv != NULL, "allocate mock server for FastCGI stream unit test");
    srv->config.port = 8899;
    strcpy(srv->config.document_root, "./www");
    strcpy(srv->config.server_tag, "SHE-Unit/1.0");
    srv->config.fastcgi_enabled = 1;
    strcpy(srv->config.fastcgi_path, "/fastcgi");

    she_connection_t *con = she_connection_init(-1, NULL);
    const char *req_raw =
        "POST /fastcgi/app.php?q=1 HTTP/1.1\r\n"
        "Host: 127.0.0.1:8899\r\n"
        "Authorization: Basic c2VjcmV0OnBhc3M=\r\n"
        "X-Custom-Hdr: alpha\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: 9\r\n\r\n";
    size_t hlen = 0;
    SHE_TEST_ASSERT(she_http_request_parse(&con->request, req_raw, strlen(req_raw), &hlen) == 1,
                    "parse HTTP POST request for FastCGI serialization");
    she_buffer_append_string_len(con->request_body, "{\"k\":123}", 9);

    she_buffer_t *stream = she_buffer_init_size(1024);
    SHE_TEST_ASSERT(she_fastcgi_build_request_stream(srv, con, 1, stream) == 0,
                    "build complete FastCGI 1.0 BEGIN_REQUEST/PARAMS/STDIN wire stream");
    const uint8_t *sb = (const uint8_t *)she_buffer_cstr(stream);
    size_t slen = she_buffer_len(stream);
    SHE_TEST_ASSERT(slen > 32 && sb[0] == FCGI_VERSION_1 && sb[1] == FCGI_BEGIN_REQUEST &&
                    sb[8] == 0 && sb[9] == FCGI_RESPONDER,
                    "FastCGI stream starts with FCGI_BEGIN_REQUEST RESPONDER record");

    int saw_custom = 0;
    int saw_auth = 0;
    for (size_t i = 0; i + 16 < slen; i++) {
        if (memcmp(sb + i, "HTTP_X_CUSTOM_HDR", 17) == 0) saw_custom = 1;
        if (memcmp(sb + i, "HTTP_AUTHORIZATION", 18) == 0) saw_auth = 1;
    }
    SHE_TEST_ASSERT(saw_custom == 1 && saw_auth == 0,
                    "FastCGI encodes HTTP_X_CUSTOM_HDR and strips SHE Authorization header");

    /* Verify TLS + mTLS + HTTP/2 propagate HTTPS, HTTP/2.0, and SSL_CLIENT_* FastCGI params */
    con->is_tls = 1;
    con->is_http2 = 1;
    con->mtls_verified = 1;
    snprintf(con->mtls_subject, sizeof(con->mtls_subject), "/CN=fcgi-client");
    snprintf(con->mtls_spiffe_id, sizeof(con->mtls_spiffe_id), "spiffe://she.mesh/ns/prod/sa/fcgi");
    snprintf(con->mtls_fingerprint, sizeof(con->mtls_fingerprint), "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    SHE_TEST_ASSERT(she_fastcgi_build_request_stream(srv, con, 1, stream) == 0,
                    "build FastCGI stream with TLS mTLS + HTTP/2 attributes");
    const uint8_t *sb_tls = (const uint8_t *)she_buffer_cstr(stream);
    size_t slen_tls = she_buffer_len(stream);
    SHE_TEST_ASSERT(memmem(sb_tls, slen_tls, "HTTP/2.0", 8) != NULL &&
                    memmem(sb_tls, slen_tls, "SSL_CLIENT_VERIFY", 17) != NULL &&
                    memmem(sb_tls, slen_tls, "SSL_CLIENT_SAN_URI", 18) != NULL &&
                    memmem(sb_tls, slen_tls, "spiffe://she.mesh/ns/prod/sa/fcgi", 33) != NULL,
                    "FastCGI encodes HTTP/2.0 protocol and SSL_CLIENT_* mTLS attributes");

    she_buffer_free(stream);
    she_connection_free(con);
    free(srv);

    /* 3. CGI response parser (\r\n\r\n with Status: 201 and \n\n with default 200) */
    const char *cgi1 = "Status: 201 Created\r\nContent-Type: application/json\r\nX-Upstream: php-fpm\r\n\r\n{\"created\":true}";
    int st = 0;
    char reason[64] = {0};
    char hdrs[512] = {0};
    const char *body = NULL;
    size_t blen = 0;
    SHE_TEST_ASSERT(she_fastcgi_parse_cgi_response(cgi1, strlen(cgi1), &st, reason, sizeof(reason),
                                                   hdrs, sizeof(hdrs), &body, &blen) == 0 &&
                    st == 201 && strcmp(reason, "Created") == 0 &&
                    blen == 16 && memcmp(body, "{\"created\":true}", 16) == 0 &&
                    strstr(hdrs, "Content-Type: application/json\r\n") != NULL,
                    "CGI parser extracts custom 201 Status, headers, and CRLFCRLF body");

    const char *cgi2 = "Content-Type: text/plain\n\nhello-lf";
    SHE_TEST_ASSERT(she_fastcgi_parse_cgi_response(cgi2, strlen(cgi2), &st, reason, sizeof(reason),
                                                   hdrs, sizeof(hdrs), &body, &blen) == 0 &&
                    st == 200 && blen == 8 && memcmp(body, "hello-lf", 8) == 0,
                    "CGI parser handles LFLF separator and defaults to 200 OK");
}

static size_t h2_find_first_frame_with_type(const uint8_t *buf, size_t len, uint8_t target_type,
                                            uint32_t target_sid, uint8_t *out_flags,
                                            const uint8_t **out_payload, uint32_t *out_plen) {
    size_t off = 0;
    while (off + 9 <= len) {
        uint32_t flen = ((uint32_t)buf[off] << 16) | ((uint32_t)buf[off + 1] << 8) | (uint32_t)buf[off + 2];
        uint8_t ftype = buf[off + 3];
        uint8_t fflags = buf[off + 4];
        uint32_t sid = (((uint32_t)(buf[off + 5] & 0x7F)) << 24) |
                       ((uint32_t)buf[off + 6] << 16) |
                       ((uint32_t)buf[off + 7] << 8) |
                       (uint32_t)buf[off + 8];
        if (off + 9 + flen > len) break;
        if (ftype == target_type && sid == target_sid) {
            if (out_flags) *out_flags = fflags;
            if (out_payload) *out_payload = buf + off + 9;
            if (out_plen) *out_plen = flen;
            return off + 9 + flen;
        }
        off += 9 + flen;
    }
    return 0;
}

static void test_http2_hpack_huffman_and_framing(void) {
    /* 1. RFC 7541 Appendix C canonical Huffman decoding vectors */
    const uint8_t huff_host[] = {0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff};
    const uint8_t huff_nc[] = {0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf};
    const uint8_t huff_ck[] = {0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9, 0x7d, 0x7f};
    const uint8_t huff_cv[] = {0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xb8, 0xe8, 0xb4, 0xbf};
    char dec[128] = {0};
    size_t dlen = 0;

    SHE_TEST_ASSERT(she_http2_huffman_decode(huff_host, sizeof(huff_host), dec, sizeof(dec), &dlen) == 0 &&
                    strcmp(dec, "www.example.com") == 0,
                    "HPACK Huffman decodes RFC 7541 C.4.1 www.example.com");
    SHE_TEST_ASSERT(she_http2_huffman_decode(huff_nc, sizeof(huff_nc), dec, sizeof(dec), &dlen) == 0 &&
                    strcmp(dec, "no-cache") == 0,
                    "HPACK Huffman decodes RFC 7541 C.4.2 no-cache");
    SHE_TEST_ASSERT(she_http2_huffman_decode(huff_ck, sizeof(huff_ck), dec, sizeof(dec), &dlen) == 0 &&
                    strcmp(dec, "custom-key") == 0,
                    "HPACK Huffman decodes RFC 7541 C.4.3 custom-key");
    SHE_TEST_ASSERT(she_http2_huffman_decode(huff_cv, sizeof(huff_cv), dec, sizeof(dec), &dlen) == 0 &&
                    strcmp(dec, "custom-value") == 0,
                    "HPACK Huffman decodes RFC 7541 C.4.3 custom-value");

    /* 2. Full HTTP/2 h2c Preface, SETTINGS, PING, HPACK HEADERS -> Security/Auth/Static dispatch */
    she_server_t *srv = (she_server_t *)calloc(1, sizeof(she_server_t));
    SHE_TEST_ASSERT(srv != NULL, "allocate mock server for HTTP/2 unit tests");
    strcpy(srv->config.document_root, "./www");
    strcpy(srv->config.server_tag, "SHE-H2-Unit/1.0");
    srv->config.http2_enabled = 1;
    srv->config.auth_enabled = 1;
    strcpy(srv->config.auth_path, "/secure/");
    strcpy(srv->config.auth_user, "h2unit");
    strcpy(srv->config.auth_pass, "h2secretpass12");
    srv->is_running = 1;
    srv->security = she_security_init(NULL);
    she_plugins_init(srv);
    she_plugins_register(srv, mod_auth_plugin_init());
    she_plugins_register(srv, mod_http2_plugin_init());

    she_shared_stats_t sh;
    memset(&sh, 0, sizeof(sh));
    g_she_shared_stats = &sh;
    g_she_worker_slot = 0;

    she_connection_t *con = she_connection_init(-1, NULL);
    con->keep_alive = 1;
    SHE_TEST_ASSERT(she_http2_upgrade_connection(srv, con) == 0 && con->is_http2 == 1,
                    "she_http2_upgrade_connection initializes HTTP/2 context");

    /* Client sends 24-byte preface + empty SETTINGS + PING("SHE_PING") */
    she_buffer_append_string_len(con->read_buf, SHE_H2_PREFACE, SHE_H2_PREFACE_LEN);
    uint8_t client_settings[9];
    she_http2_pack_frame_header(client_settings, 0, SHE_H2_FRAME_SETTINGS, SHE_H2_FLAG_NONE, 0);
    she_buffer_append_string_len(con->read_buf, (const char *)client_settings, 9);

    uint8_t ping_frame[17];
    she_http2_pack_frame_header(ping_frame, 8, SHE_H2_FRAME_PING, SHE_H2_FLAG_NONE, 0);
    memcpy(ping_frame + 9, "SHE_PING", 8);
    she_buffer_append_string_len(con->read_buf, (const char *)ping_frame, sizeof(ping_frame));

    SHE_TEST_ASSERT(she_http2_process_buffer(srv, con) == 1 && she_buffer_is_empty(con->read_buf) == 1,
                    "HTTP/2 consumes preface + SETTINGS + PING and queues outbound frames");

    char out_buf[8192];
    size_t out_len = 0;
    collect_chunkqueue_bytes(con->write_queue, out_buf, sizeof(out_buf), &out_len);
    uint8_t fflags = 0;
    const uint8_t *fpay = NULL;
    uint32_t fplen = 0;
    SHE_TEST_ASSERT(h2_find_first_frame_with_type((const uint8_t *)out_buf, out_len, SHE_H2_FRAME_SETTINGS, 0, &fflags, &fpay, &fplen) > 0 &&
                    fflags == 0 && fplen == 24,
                    "HTTP/2 emits Server SETTINGS frame (4 params = 24 bytes)");
    SHE_TEST_ASSERT(h2_find_first_frame_with_type((const uint8_t *)out_buf, out_len, SHE_H2_FRAME_PING, 0, &fflags, &fpay, &fplen) > 0 &&
                    (fflags & SHE_H2_FLAG_ACK) != 0 && fplen == 8 && memcmp(fpay, "SHE_PING", 8) == 0,
                    "HTTP/2 replies to PING with PING ACK and identical 8-byte opaque payload");

    /* Stream 1: GET /h2-status?json=1 anonymously -> expects :status 401 (static index 8? Wait 401 literal!) */
    she_chunkqueue_reset(con->write_queue);
    uint8_t hpack_anon[64];
    size_t hp_len = 0;
    hpack_anon[hp_len++] = 0x82; /* :method: GET */
    hpack_anon[hp_len++] = 0x86; /* :scheme: http */
    hpack_anon[hp_len++] = 0x04; /* :path literal without indexing */
    hpack_anon[hp_len++] = 17;
    memcpy(hpack_anon + hp_len, "/h2-status?json=1", 17);
    hp_len += 17;
    hpack_anon[hp_len++] = 0x01; /* :authority */
    hpack_anon[hp_len++] = 9;
    memcpy(hpack_anon + hp_len, "127.0.0.1", 9);
    hp_len += 9;

    uint8_t hdr_s1[128];
    she_http2_pack_frame_header(hdr_s1, (uint32_t)hp_len, SHE_H2_FRAME_HEADERS,
                                SHE_H2_FLAG_END_STREAM | SHE_H2_FLAG_END_HEADERS, 1);
    memcpy(hdr_s1 + 9, hpack_anon, hp_len);
    she_buffer_append_string_len(con->read_buf, (const char *)hdr_s1, 9 + hp_len);
    SHE_TEST_ASSERT(she_http2_process_buffer(srv, con) == 1, "HTTP/2 stream 1 anonymous /h2-status processed");
    collect_chunkqueue_bytes(con->write_queue, out_buf, sizeof(out_buf), &out_len);
    SHE_TEST_ASSERT(h2_find_first_frame_with_type((const uint8_t *)out_buf, out_len, SHE_H2_FRAME_HEADERS, 1, &fflags, &fpay, &fplen) > 0 &&
                    fplen >= 5 && fpay[0] == 0x08 && fpay[1] == 3 && memcmp(fpay + 2, "401", 3) == 0,
                    "HTTP/2 stream 1 anonymous /h2-status returns :status 401 via mod_auth");

    /* Stream 3: GET /h2-status?json=1 with valid Basic Auth -> expects :status 200 (0x88) and JSON DATA */
    she_chunkqueue_reset(con->write_queue);
    const char *auth_val = "Basic aDJ1bml0Omgyc2VjcmV0cGFzczEy"; /* base64("h2unit:h2secretpass12") */
    uint8_t hpack_auth[128];
    size_t ha_len = 0;
    hpack_auth[ha_len++] = 0x82;
    hpack_auth[ha_len++] = 0x86;
    hpack_auth[ha_len++] = 0x04;
    hpack_auth[ha_len++] = 17;
    memcpy(hpack_auth + ha_len, "/h2-status?json=1", 17);
    ha_len += 17;
    hpack_auth[ha_len++] = 0x01;
    hpack_auth[ha_len++] = 9;
    memcpy(hpack_auth + ha_len, "127.0.0.1", 9);
    ha_len += 9;
    hpack_auth[ha_len++] = 0x0F; /* 4-bit prefix: index 23 = authorization (15 + 8) */
    hpack_auth[ha_len++] = 0x08;
    hpack_auth[ha_len++] = (uint8_t)strlen(auth_val);
    memcpy(hpack_auth + ha_len, auth_val, strlen(auth_val));
    ha_len += strlen(auth_val);

    uint8_t hdr_s3[256];
    she_http2_pack_frame_header(hdr_s3, (uint32_t)ha_len, SHE_H2_FRAME_HEADERS,
                                SHE_H2_FLAG_END_STREAM | SHE_H2_FLAG_END_HEADERS, 3);
    memcpy(hdr_s3 + 9, hpack_auth, ha_len);
    she_buffer_append_string_len(con->read_buf, (const char *)hdr_s3, 9 + ha_len);
    SHE_TEST_ASSERT(she_http2_process_buffer(srv, con) == 1, "HTTP/2 stream 3 authenticated /h2-status processed");
    collect_chunkqueue_bytes(con->write_queue, out_buf, sizeof(out_buf), &out_len);
    SHE_TEST_ASSERT(h2_find_first_frame_with_type((const uint8_t *)out_buf, out_len, SHE_H2_FRAME_HEADERS, 3, &fflags, &fpay, &fplen) > 0 &&
                    fplen >= 1 && fpay[0] == 0x88,
                    "HTTP/2 stream 3 authenticated /h2-status encodes :status 200 (0x88)");
    SHE_TEST_ASSERT(h2_find_first_frame_with_type((const uint8_t *)out_buf, out_len, SHE_H2_FRAME_DATA, 3, &fflags, &fpay, &fplen) > 0 &&
                    (fflags & SHE_H2_FLAG_END_STREAM) != 0 && fplen > 20 &&
                    memmem(fpay, fplen, "rfc9113-h2c-and-alpn-h2", 23) != NULL,
                    "HTTP/2 stream 3 DATA frame delivers /h2-status JSON payload");

    she_server_stats_t snap;
    she_stats_snapshot(srv, &snap);
    SHE_TEST_ASSERT(snap.h2_connections == 1 && snap.h2_streams >= 2 && snap.h2_frames_rx >= 4 && snap.h2_frames_tx >= 6,
                    "shared-memory telemetry aggregates HTTP/2 connections, streams, and RX/TX frames");

    /* WINDOW_UPDATE connection window increment + RFC 9113 flow-control overflow GOAWAY */
    she_chunkqueue_reset(con->write_queue);
    uint8_t wu_ok[13];
    she_http2_pack_frame_header(wu_ok, 4, SHE_H2_FRAME_WINDOW_UPDATE, SHE_H2_FLAG_NONE, 0);
    uint32_t inc_ok = htonl(1024U);
    memcpy(wu_ok + 9, &inc_ok, 4);
    she_buffer_append_string_len(con->read_buf, (const char *)wu_ok, sizeof(wu_ok));
    SHE_TEST_ASSERT(she_http2_process_buffer(srv, con) == 0,
                    "valid connection WINDOW_UPDATE increments send window without error");

    uint8_t wu_ovf[13];
    she_http2_pack_frame_header(wu_ovf, 4, SHE_H2_FRAME_WINDOW_UPDATE, SHE_H2_FLAG_NONE, 0);
    uint32_t inc_ovf = htonl(0x7FFFFFFFU);
    memcpy(wu_ovf + 9, &inc_ovf, 4);
    she_buffer_append_string_len(con->read_buf, (const char *)wu_ovf, sizeof(wu_ovf));
    SHE_TEST_ASSERT(she_http2_process_buffer(srv, con) == -1 && con->keep_alive == 0,
                    "WINDOW_UPDATE overflow > 2^31-1 rejected with FLOW_CONTROL_ERROR GOAWAY");

    /* HTTP/2 RFC 7541 static-table name-index optimization check */
    SHE_TEST_ASSERT(she_http2_static_name_index("etag") == 34 &&
                    she_http2_static_name_index("content-type") == 31 &&
                    she_http2_static_name_index("content-length") == 28 &&
                    she_http2_static_name_index("date") == 33 &&
                    she_http2_static_name_index("last-modified") == 44 &&
                    she_http2_static_name_index("server") == 54 &&
                    she_http2_static_name_index("vary") == 59 &&
                    she_http2_static_name_index("accept-ranges") == 18 &&
                    she_http2_static_name_index("x-custom-unindexed") == 0,
                    "HTTP/2 static-table name indices match RFC 7541 Appendix A");

    she_http2_cleanup_connection(srv, con);
    g_she_shared_stats = NULL;
    she_connection_free(con);
    she_security_free(srv->security);
    she_plugins_cleanup(srv);
    free(srv);
}

int main(void) {
    printf("Running SHE C11 Formal Verification & Unit Test Suite...\n");
    test_buffer_subsystem();
    test_http_parser_and_sanitization();
    test_security_engine();
    test_config_loader_and_plugins();
    test_auth_and_vhost_hardening();
    test_ssl_configuration_validation();
    test_ipv6_addressing_and_host_validation();
    test_websocket_rfc6455_and_shared_stats();
    test_fastcgi_protocol_and_cgi_parser();
    test_http2_hpack_huffman_and_framing();
    test_proxy_chunked_decoder();
    test_proxy_backend_list_parser();
    test_etag_and_conditional_caching();
    test_fastcgi_backend_list_parser();
    test_if_range_and_deflate_qvalue();
    test_unix_socket_backend_parsers();
    test_if_match_and_ius_preconditions();
    test_http_parser_smuggling_and_rfc_hardening();
    test_security_host_suffix_uri_encoding_and_hsts();
    printf("[PASS] %d/%d C11 assertions passed cleanly.\n", g_tests_passed, g_tests_run);
    return 0;
}
