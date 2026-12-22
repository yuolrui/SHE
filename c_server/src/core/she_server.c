#include "core/she_server.h"
#include "net/she_net.h"
#include "modules/she_plugin.h"
#include "modules/mod_status.h"
#include "modules/mod_indexfile.h"
#include "modules/mod_dirlisting.h"
#include "modules/mod_accesslog.h"
#include "modules/mod_auth.h"
#include "modules/mod_vhost.h"
#include "modules/mod_fastcgi.h"
#include "modules/mod_rewrite.h"
#include "modules/mod_deflate.h"
#include "modules/mod_proxy.h"
#include "modules/mod_websocket.h"
#include "modules/mod_ssl.h"
#include "modules/mod_http2.h"
#include "modules/mod_wasm.h"
#include "modules/mod_ebpf.h"
#include "modules/mod_acme.h"
#include "modules/mod_quic.h"
#include "modules/mod_wireguard.h"
#include "modules/mod_grpc.h"
#include "modules/mod_ai_gateway.h"
#include "modules/mod_raft.h"
#include "modules/mod_otel.h"
#include "modules/mod_dpdk.h"
#include "modules/mod_tc_flower.h"
#include "modules/mod_hw_mesh.h"
#include "modules/mod_pqc.h"
#include "modules/mod_http4.h"
#include "modules/mod_terabit_fabric.h"
#include "modules/mod_qkd.h"
#include "modules/mod_nanocore.h"
#include "modules/mod_neural_routing.h"
#include "modules/mod_waveguide.h"
#include "modules/mod_dtn_bundle.h"
#include "modules/mod_planetary_grid.h"
#include "modules/mod_self_heal.h"
#include "modules/mod_sandbox.h"
#include "modules/mod_metrics.h"
#include "modules/mod_proxy_pool.h"
#include "modules/mod_mtls.h"
#include "modules/mod_cloud_mesh.h"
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
#include "core/she_config.h"
#include "security/she_security.h"
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>
#include <sys/socket.h>

she_server_t *g_she_server = NULL;
she_shared_stats_t *g_she_shared_stats = NULL;
int g_she_worker_slot = 0;

static int she_worker_slot_safe(void) {
    if (g_she_worker_slot >= 0 && g_she_worker_slot < SHE_MAX_WORKERS) {
        return g_she_worker_slot;
    }
    return 0;
}

void she_stats_inc_connection(she_server_t *srv) {
    if (srv) {
        srv->stats.active_connections++;
        srv->stats.total_connections++;
    }
    if (g_she_shared_stats) {
        int slot = she_worker_slot_safe();
        atomic_fetch_add_explicit(&g_she_shared_stats->worker_active_connections[slot], 1U, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_she_shared_stats->total_connections, 1ULL, memory_order_relaxed);
    }
}

void she_stats_dec_connection(she_server_t *srv) {
    if (srv && srv->stats.active_connections > 0) {
        srv->stats.active_connections--;
    }
    if (g_she_shared_stats) {
        int slot = she_worker_slot_safe();
        uint32_t cur = atomic_load_explicit(&g_she_shared_stats->worker_active_connections[slot], memory_order_relaxed);
        if (cur > 0) {
            atomic_fetch_sub_explicit(&g_she_shared_stats->worker_active_connections[slot], 1U, memory_order_relaxed);
        }
    }
}

void she_stats_inc_request(she_server_t *srv) {
    if (srv) srv->stats.total_requests++;
    if (g_she_shared_stats) {
        atomic_fetch_add_explicit(&g_she_shared_stats->total_requests, 1ULL, memory_order_relaxed);
    }
}

void she_stats_add_bytes_read(she_server_t *srv, uint64_t bytes) {
    if (bytes == 0) return;
    if (srv) srv->stats.bytes_read += bytes;
    if (g_she_shared_stats) {
        atomic_fetch_add_explicit(&g_she_shared_stats->bytes_read, bytes, memory_order_relaxed);
    }
}

void she_stats_add_bytes_written(she_server_t *srv, uint64_t bytes) {
    if (bytes == 0) return;
    if (srv) srv->stats.bytes_written += bytes;
    if (g_she_shared_stats) {
        atomic_fetch_add_explicit(&g_she_shared_stats->bytes_written, bytes, memory_order_relaxed);
    }
}

void she_stats_inc_status(she_server_t *srv, int status) {
    switch (status) {
        case 200:
            if (srv) srv->stats.status_200++;
            if (g_she_shared_stats) atomic_fetch_add_explicit(&g_she_shared_stats->status_200, 1ULL, memory_order_relaxed);
            break;
        case 206:
            if (srv) srv->stats.status_206++;
            if (g_she_shared_stats) atomic_fetch_add_explicit(&g_she_shared_stats->status_206, 1ULL, memory_order_relaxed);
            break;
        case 301:
            if (srv) srv->stats.status_301++;
            if (g_she_shared_stats) atomic_fetch_add_explicit(&g_she_shared_stats->status_301, 1ULL, memory_order_relaxed);
            break;
        case 302:
            if (srv) srv->stats.status_302++;
            if (g_she_shared_stats) atomic_fetch_add_explicit(&g_she_shared_stats->status_302, 1ULL, memory_order_relaxed);
            break;
        case 304:
            if (srv) srv->stats.status_304++;
            if (g_she_shared_stats) atomic_fetch_add_explicit(&g_she_shared_stats->status_304, 1ULL, memory_order_relaxed);
            break;
        case 400:
            if (srv) srv->stats.status_400++;
            if (g_she_shared_stats) atomic_fetch_add_explicit(&g_she_shared_stats->status_400, 1ULL, memory_order_relaxed);
            break;
        case 401:
            if (srv) srv->stats.status_401++;
            if (g_she_shared_stats) atomic_fetch_add_explicit(&g_she_shared_stats->status_401, 1ULL, memory_order_relaxed);
            break;
        case 403:
            if (srv) srv->stats.status_403++;
            if (g_she_shared_stats) atomic_fetch_add_explicit(&g_she_shared_stats->status_403, 1ULL, memory_order_relaxed);
            break;
        case 404:
            if (srv) srv->stats.status_404++;
            if (g_she_shared_stats) atomic_fetch_add_explicit(&g_she_shared_stats->status_404, 1ULL, memory_order_relaxed);
            break;
        case 405:
            if (srv) srv->stats.status_405++;
            if (g_she_shared_stats) atomic_fetch_add_explicit(&g_she_shared_stats->status_405, 1ULL, memory_order_relaxed);
            break;
        case 429:
            if (srv) srv->stats.status_429++;
            if (g_she_shared_stats) atomic_fetch_add_explicit(&g_she_shared_stats->status_429, 1ULL, memory_order_relaxed);
            break;
        case 500:
        case 502:
        case 504:
            if (srv) srv->stats.status_500++;
            if (g_she_shared_stats) atomic_fetch_add_explicit(&g_she_shared_stats->status_500, 1ULL, memory_order_relaxed);
            break;
        default:
            break;
    }
}

void she_stats_inc_compressed(she_server_t *srv, uint64_t bytes_saved) {
    if (srv) {
        srv->stats.requests_compressed++;
        srv->stats.bytes_compressed_saved += bytes_saved;
    }
    if (g_she_shared_stats) {
        atomic_fetch_add_explicit(&g_she_shared_stats->requests_compressed, 1ULL, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_she_shared_stats->bytes_compressed_saved, bytes_saved, memory_order_relaxed);
    }
}

void she_stats_inc_proxied(she_server_t *srv) {
    if (srv) srv->stats.requests_proxied++;
    if (g_she_shared_stats) {
        atomic_fetch_add_explicit(&g_she_shared_stats->requests_proxied, 1ULL, memory_order_relaxed);
    }
}

void she_stats_inc_reload(she_server_t *srv, time_t reload_ts) {
    if (srv) {
        srv->stats.config_reloads++;
        srv->stats.last_reload_time = reload_ts;
    }
    if (g_she_shared_stats) {
        atomic_fetch_add_explicit(&g_she_shared_stats->config_reloads, 1ULL, memory_order_relaxed);
        atomic_store_explicit(&g_she_shared_stats->last_reload_time, reload_ts, memory_order_relaxed);
    }
}

void she_stats_inc_rate_block(she_server_t *srv) {
    if (srv) srv->stats.rate_blocks++;
    if (g_she_shared_stats) {
        atomic_fetch_add_explicit(&g_she_shared_stats->rate_blocks, 1ULL, memory_order_relaxed);
    }
}

void she_stats_inc_host_rejection(she_server_t *srv) {
    if (srv) srv->stats.host_rejections++;
    if (g_she_shared_stats) {
        atomic_fetch_add_explicit(&g_she_shared_stats->host_rejections, 1ULL, memory_order_relaxed);
    }
}

void she_stats_inc_ws_handshake(she_server_t *srv) {
    if (srv) {
        srv->stats.ws_handshakes++;
        srv->stats.ws_active_sessions++;
    }
    if (g_she_shared_stats) {
        int slot = she_worker_slot_safe();
        atomic_fetch_add_explicit(&g_she_shared_stats->ws_handshakes, 1ULL, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_she_shared_stats->worker_ws_sessions[slot], 1U, memory_order_relaxed);
    }
}

void she_stats_dec_ws_session(she_server_t *srv) {
    if (srv && srv->stats.ws_active_sessions > 0) {
        srv->stats.ws_active_sessions--;
    }
    if (g_she_shared_stats) {
        int slot = she_worker_slot_safe();
        uint32_t cur = atomic_load_explicit(&g_she_shared_stats->worker_ws_sessions[slot], memory_order_relaxed);
        if (cur > 0) {
            atomic_fetch_sub_explicit(&g_she_shared_stats->worker_ws_sessions[slot], 1U, memory_order_relaxed);
        }
    }
}

void she_stats_inc_ws_rx(she_server_t *srv) {
    if (srv) srv->stats.ws_frames_rx++;
    if (g_she_shared_stats) {
        atomic_fetch_add_explicit(&g_she_shared_stats->ws_frames_rx, 1ULL, memory_order_relaxed);
    }
}

void she_stats_inc_ws_tx(she_server_t *srv) {
    if (srv) srv->stats.ws_frames_tx++;
    if (g_she_shared_stats) {
        atomic_fetch_add_explicit(&g_she_shared_stats->ws_frames_tx, 1ULL, memory_order_relaxed);
    }
}

void she_stats_inc_fcgi_req(she_server_t *srv) {
    if (srv) srv->stats.fcgi_requests++;
    if (g_she_shared_stats) {
        atomic_fetch_add_explicit(&g_she_shared_stats->fcgi_requests, 1ULL, memory_order_relaxed);
    }
}

void she_stats_inc_fcgi_err(she_server_t *srv) {
    if (srv) srv->stats.fcgi_errors++;
    if (g_she_shared_stats) {
        atomic_fetch_add_explicit(&g_she_shared_stats->fcgi_errors, 1ULL, memory_order_relaxed);
    }
}

void she_stats_inc_h2_conn(she_server_t *srv) {
    if (srv) srv->stats.h2_connections++;
    if (g_she_shared_stats) {
        atomic_fetch_add_explicit(&g_she_shared_stats->h2_connections, 1ULL, memory_order_relaxed);
    }
}

void she_stats_inc_h2_stream(she_server_t *srv) {
    if (srv) srv->stats.h2_streams++;
    if (g_she_shared_stats) {
        atomic_fetch_add_explicit(&g_she_shared_stats->h2_streams, 1ULL, memory_order_relaxed);
    }
}

void she_stats_inc_h2_rx(she_server_t *srv) {
    if (srv) srv->stats.h2_frames_rx++;
    if (g_she_shared_stats) {
        atomic_fetch_add_explicit(&g_she_shared_stats->h2_frames_rx, 1ULL, memory_order_relaxed);
    }
}

void she_stats_inc_h2_tx(she_server_t *srv) {
    if (srv) srv->stats.h2_frames_tx++;
    if (g_she_shared_stats) {
        atomic_fetch_add_explicit(&g_she_shared_stats->h2_frames_tx, 1ULL, memory_order_relaxed);
    }
}

void she_stats_inc_mtls_verified(she_server_t *srv) {
    if (srv) srv->stats.mtls_verified++;
    if (g_she_shared_stats) {
        atomic_fetch_add_explicit(&g_she_shared_stats->mtls_verified, 1ULL, memory_order_relaxed);
    }
}

void she_stats_inc_mtls_rejected(she_server_t *srv) {
    if (srv) srv->stats.mtls_rejected++;
    if (g_she_shared_stats) {
        atomic_fetch_add_explicit(&g_she_shared_stats->mtls_rejected, 1ULL, memory_order_relaxed);
    }
}

void she_stats_snapshot(const she_server_t *srv, she_server_stats_t *out) {
    if (!out) return;
    if (srv) {
        *out = srv->stats;
    } else {
        memset(out, 0, sizeof(*out));
    }

    out->active_workers = (srv && srv->config.workers > 0) ? (uint32_t)srv->config.workers : 1U;
    if (srv && srv->security) {
        if (srv->security->total_rate_blocks > out->rate_blocks) {
            out->rate_blocks = srv->security->total_rate_blocks;
        }
        if (srv->security->total_host_rejections > out->host_rejections) {
            out->host_rejections = srv->security->total_host_rejections;
        }
    }

    if (g_she_shared_stats) {
        out->total_connections = atomic_load_explicit(&g_she_shared_stats->total_connections, memory_order_relaxed);
        out->total_requests = atomic_load_explicit(&g_she_shared_stats->total_requests, memory_order_relaxed);
        uint32_t sum_con = 0;
        uint32_t sum_ws = 0;
        for (int i = 0; i < SHE_MAX_WORKERS; i++) {
            sum_con += atomic_load_explicit(&g_she_shared_stats->worker_active_connections[i], memory_order_relaxed);
            sum_ws += atomic_load_explicit(&g_she_shared_stats->worker_ws_sessions[i], memory_order_relaxed);
        }
        out->active_connections = sum_con;
        out->ws_active_sessions = sum_ws;
        out->bytes_read = atomic_load_explicit(&g_she_shared_stats->bytes_read, memory_order_relaxed);
        out->bytes_written = atomic_load_explicit(&g_she_shared_stats->bytes_written, memory_order_relaxed);
        out->status_200 = atomic_load_explicit(&g_she_shared_stats->status_200, memory_order_relaxed);
        out->status_206 = atomic_load_explicit(&g_she_shared_stats->status_206, memory_order_relaxed);
        out->status_301 = atomic_load_explicit(&g_she_shared_stats->status_301, memory_order_relaxed);
        out->status_302 = atomic_load_explicit(&g_she_shared_stats->status_302, memory_order_relaxed);
        out->status_304 = atomic_load_explicit(&g_she_shared_stats->status_304, memory_order_relaxed);
        out->status_400 = atomic_load_explicit(&g_she_shared_stats->status_400, memory_order_relaxed);
        out->status_401 = atomic_load_explicit(&g_she_shared_stats->status_401, memory_order_relaxed);
        out->status_403 = atomic_load_explicit(&g_she_shared_stats->status_403, memory_order_relaxed);
        out->status_404 = atomic_load_explicit(&g_she_shared_stats->status_404, memory_order_relaxed);
        out->status_405 = atomic_load_explicit(&g_she_shared_stats->status_405, memory_order_relaxed);
        out->status_429 = atomic_load_explicit(&g_she_shared_stats->status_429, memory_order_relaxed);
        out->status_500 = atomic_load_explicit(&g_she_shared_stats->status_500, memory_order_relaxed);
        out->requests_compressed = atomic_load_explicit(&g_she_shared_stats->requests_compressed, memory_order_relaxed);
        out->bytes_compressed_saved = atomic_load_explicit(&g_she_shared_stats->bytes_compressed_saved, memory_order_relaxed);
        out->requests_proxied = atomic_load_explicit(&g_she_shared_stats->requests_proxied, memory_order_relaxed);
        out->config_reloads = atomic_load_explicit(&g_she_shared_stats->config_reloads, memory_order_relaxed);
        out->rate_blocks = atomic_load_explicit(&g_she_shared_stats->rate_blocks, memory_order_relaxed);
        out->host_rejections = atomic_load_explicit(&g_she_shared_stats->host_rejections, memory_order_relaxed);
        out->ws_handshakes = atomic_load_explicit(&g_she_shared_stats->ws_handshakes, memory_order_relaxed);
        out->ws_frames_rx = atomic_load_explicit(&g_she_shared_stats->ws_frames_rx, memory_order_relaxed);
        out->ws_frames_tx = atomic_load_explicit(&g_she_shared_stats->ws_frames_tx, memory_order_relaxed);
        out->fcgi_requests = atomic_load_explicit(&g_she_shared_stats->fcgi_requests, memory_order_relaxed);
        out->fcgi_errors = atomic_load_explicit(&g_she_shared_stats->fcgi_errors, memory_order_relaxed);
        out->h2_connections = atomic_load_explicit(&g_she_shared_stats->h2_connections, memory_order_relaxed);
        out->h2_streams = atomic_load_explicit(&g_she_shared_stats->h2_streams, memory_order_relaxed);
        out->h2_frames_rx = atomic_load_explicit(&g_she_shared_stats->h2_frames_rx, memory_order_relaxed);
        out->h2_frames_tx = atomic_load_explicit(&g_she_shared_stats->h2_frames_tx, memory_order_relaxed);
        out->mtls_verified = atomic_load_explicit(&g_she_shared_stats->mtls_verified, memory_order_relaxed);
        out->mtls_rejected = atomic_load_explicit(&g_she_shared_stats->mtls_rejected, memory_order_relaxed);
        out->worker_restarts = atomic_load_explicit(&g_she_shared_stats->worker_restarts, memory_order_relaxed);
        uint32_t w_act = atomic_load_explicit(&g_she_shared_stats->active_workers, memory_order_relaxed);
        if (w_act > 0) out->active_workers = w_act;
        time_t st = atomic_load_explicit(&g_she_shared_stats->start_time, memory_order_relaxed);
        if (st > 0) out->start_time = st;
        time_t lr = atomic_load_explicit(&g_she_shared_stats->last_reload_time, memory_order_relaxed);
        if (lr > 0) out->last_reload_time = lr;
    }
}

static void she_server_accept_loop(she_server_t *srv, int listen_fd, int is_tls) {
    if (!srv || listen_fd < 0) return;
    
    while (1) {
        struct sockaddr_storage client_addr;
        memset(&client_addr, 0, sizeof(client_addr));
        int client_fd = she_net_accept_client(listen_fd, &client_addr);
        if (client_fd < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            break;
        }
        
        if (client_fd >= srv->max_con_fds) {
            close(client_fd);
            continue;
        }
        
        if (srv->stats.active_connections >= (uint32_t)srv->config.max_connections) {
            close(client_fd);
            continue;
        }
        
        she_connection_t *con = she_connection_init(client_fd, &client_addr);
        if (!con) {
            close(client_fd);
            continue;
        }
        
        if (is_tls) {
            SSL_CTX *ctx = she_ssl_get_context();
            if (!ctx || !she_ssl_is_ready()) {
                she_connection_free(con);
                close(client_fd);
                continue;
            }
            con->ssl = SSL_new(ctx);
            if (!con->ssl || SSL_set_fd(con->ssl, client_fd) != 1) {
                she_connection_free(con);
                close(client_fd);
                continue;
            }
            SSL_set_accept_state(con->ssl);
            con->is_tls = 1;
            con->tls_handshake_done = 0;
        }

        con->keep_alive_max_requests = srv->config.max_keepalive_requests;
        
        srv->fd_to_con[client_fd] = con;
        she_stats_inc_connection(srv);
        
        if (she_fdevent_register(srv->ev, client_fd, she_connection_handle_fdevent, con) != 0) {
            she_server_close_connection(srv, con);
            continue;
        }
        
        she_connection_state_machine(srv, con);
    }
}

static void she_server_accept_handler(void *context, int revents) {
    she_server_t *srv = (she_server_t *)context;
    if (!srv || !(revents & SHE_FDEVENT_IN)) return;
    she_server_accept_loop(srv, srv->srv_socket, srv->tls_active && srv->config.ssl_tls_port <= 0);
}

static void she_server_accept_tls_handler(void *context, int revents) {
    she_server_t *srv = (she_server_t *)context;
    if (!srv || !(revents & SHE_FDEVENT_IN)) return;
    she_server_accept_loop(srv, srv->tls_socket, 1);
}

she_server_t *she_server_init(const she_server_config_t *cfg) {
    she_server_t *srv = (she_server_t *)calloc(1, sizeof(she_server_t));
    if (!srv) return NULL;
    
    if (cfg) {
        srv->config = *cfg;
    } else {
        strcpy(srv->config.bind_ip, "0.0.0.0");
        srv->config.port = 8899;
        strcpy(srv->config.document_root, "./www");
        srv->config.max_connections = 1024;
        srv->config.keepalive_timeout_sec = 15;
        srv->config.read_timeout_sec = 10;
        srv->config.max_keepalive_requests = 100;
        strcpy(srv->config.server_tag, "SHE/1.0 (Secure HTTP Engine)");
        srv->config.verbose = 1;
        
        srv->config.security_cfg.enable_rate_limit = 1;
        srv->config.security_cfg.rate_limit_rps = 40.0;
        srv->config.security_cfg.rate_limit_burst = 30.0;
        srv->config.security_cfg.enable_security_headers = 1;
        srv->config.security_cfg.strict_host_check = 1;
        srv->config.security_cfg.block_smuggling = 1;
        srv->config.fastcgi_enabled = 1;
        strcpy(srv->config.fastcgi_path, "/fastcgi");
        srv->config.fastcgi_backend[0] = '\0';
        srv->config.fastcgi_fail_cooldown_sec = 10;
        srv->config.proxy_pool_size = 16;
        srv->config.proxy_fail_cooldown_sec = 10;
        srv->config.http2_enabled = 1;
    }
    
    srv->srv_socket = -1;
    srv->tls_socket = -1;
    srv->tls_active = 0;
    srv->max_con_fds = srv->config.max_connections + 64;
    
    srv->ev = she_fdevent_init(srv->max_con_fds);
    if (!srv->ev) {
        free(srv);
        return NULL;
    }
    
    srv->fd_to_con = (she_connection_t **)calloc(srv->max_con_fds, sizeof(she_connection_t *));
    if (!srv->fd_to_con) {
        she_fdevent_free(srv->ev);
        free(srv);
        return NULL;
    }
    
    srv->stats.start_time = time(NULL);
    srv->is_running = 0;
    
    /* Initialize security subsystem */
    srv->security = she_security_init(&srv->config.security_cfg);
    
    /* Initialize and register SHE modular plugin pipeline */
    she_plugins_init(srv);
    she_plugins_register(srv, mod_rewrite_plugin_init());
    she_plugins_register(srv, mod_vhost_plugin_init());
    she_plugins_register(srv, mod_auth_plugin_init());
    she_plugins_register(srv, mod_ssl_plugin_init());
    she_plugins_register(srv, mod_http2_plugin_init());
    she_plugins_register(srv, mod_websocket_plugin_init());
    she_plugins_register(srv, mod_wasm_plugin_init());
    she_plugins_register(srv, mod_ebpf_plugin_init());
    she_plugins_register(srv, mod_acme_plugin_init());
    she_plugins_register(srv, mod_quic_plugin_init());
    she_plugins_register(srv, mod_wireguard_plugin_init());
    she_plugins_register(srv, mod_grpc_plugin_init());
    she_plugins_register(srv, mod_ai_gateway_plugin_init());
    she_plugins_register(srv, mod_raft_plugin_init());
    she_plugins_register(srv, mod_otel_plugin_init());
    she_plugins_register(srv, mod_dpdk_plugin_init());
    she_plugins_register(srv, mod_tc_flower_plugin_init());
    she_plugins_register(srv, mod_hw_mesh_plugin_init());
    she_plugins_register(srv, mod_pqc_plugin_init());
    she_plugins_register(srv, mod_http4_plugin_init());
    she_plugins_register(srv, mod_terabit_fabric_plugin_init());
    she_plugins_register(srv, mod_qkd_plugin_init());
    she_plugins_register(srv, mod_nanocore_plugin_init());
    she_plugins_register(srv, mod_neural_routing_plugin_init());
    she_plugins_register(srv, mod_waveguide_plugin_init());
    she_plugins_register(srv, mod_dtn_bundle_plugin_init());
    she_plugins_register(srv, mod_planetary_grid_plugin_init());
    she_plugins_register(srv, mod_self_heal_plugin_init());
    she_plugins_register(srv, mod_sandbox_plugin_init());
    she_plugins_register(srv, mod_metrics_plugin_init());
    she_plugins_register(srv, mod_proxy_pool_plugin_init());
    she_plugins_register(srv, mod_mtls_plugin_init());
    she_plugins_register(srv, mod_cloud_mesh_plugin_init());
    she_plugins_register(srv, mod_io_uring_plugin_init());
    she_plugins_register(srv, mod_xds_plugin_init());
    she_plugins_register(srv, mod_profiler_plugin_init());
    she_plugins_register(srv, mod_dpu_offload_plugin_init());
    she_plugins_register(srv, mod_zk_attest_plugin_init());
    she_plugins_register(srv, mod_rdma_plugin_init());
    she_plugins_register(srv, mod_cpo_plugin_init());
    she_plugins_register(srv, mod_bbrv3_plugin_init());
    she_plugins_register(srv, mod_formal_fsm_plugin_init());
    she_plugins_register(srv, mod_afxdp_plugin_init());
    she_plugins_register(srv, mod_federation_plugin_init());
    she_plugins_register(srv, mod_replay_plugin_init());
    she_plugins_register(srv, mod_enclave_plugin_init());
    she_plugins_register(srv, mod_neuro_edge_plugin_init());
    she_plugins_register(srv, mod_keyvault_plugin_init());
    she_plugins_register(srv, mod_gpu_tee_plugin_init());
    she_plugins_register(srv, mod_mldsa_mesh_plugin_init());
    she_plugins_register(srv, mod_rdma_snap_plugin_init());
    she_plugins_register(srv, mod_cxl_fabric_plugin_init());
    she_plugins_register(srv, mod_orbital_mesh_plugin_init());
    she_plugins_register(srv, mod_mpc_telemetry_plugin_init());
    she_plugins_register(srv, mod_cxl_rdma_plugin_init());
    she_plugins_register(srv, mod_orbital_qkd_plugin_init());
    she_plugins_register(srv, mod_policy_synth_plugin_init());
    she_plugins_register(srv, mod_photonic_allreduce_plugin_init());
    she_plugins_register(srv, mod_tee_ledger_plugin_init());
    she_plugins_register(srv, mod_chaos_governor_plugin_init());
    she_plugins_register(srv, mod_photonic_hv_plugin_init());
    she_plugins_register(srv, mod_threshold_bft_plugin_init());
    she_plugins_register(srv, mod_carbon_sla_plugin_init());
    she_plugins_register(srv, mod_zk_optical_plugin_init());
    she_plugins_register(srv, mod_sovereign_migrate_plugin_init());
    she_plugins_register(srv, mod_thermal_guard_plugin_init());
    she_plugins_register(srv, mod_qrepeater_plugin_init());
    she_plugins_register(srv, mod_photonic_sched_plugin_init());
    she_plugins_register(srv, mod_verifiable_ai_plugin_init());
    she_plugins_register(srv, mod_orbital_cluster_plugin_init());
    she_plugins_register(srv, mod_microcode_evolve_plugin_init());
    she_plugins_register(srv, mod_bio_quorum_plugin_init());
    she_plugins_register(srv, mod_agi_fabric_plugin_init());
    she_plugins_register(srv, mod_silicon_heal_plugin_init());
    she_plugins_register(srv, mod_zk_invariance_plugin_init());
    she_plugins_register(srv, mod_cryo_switch_plugin_init());
    she_plugins_register(srv, mod_lagrange_relay_plugin_init());
    she_plugins_register(srv, mod_cheri_mte_plugin_init());
    she_plugins_register(srv, mod_swarm_beam_plugin_init());
    she_plugins_register(srv, mod_neutrino_ledger_plugin_init());
    she_plugins_register(srv, mod_rtl_equiv_plugin_init());
    she_plugins_register(srv, mod_oort_lens_plugin_init());
    she_plugins_register(srv, mod_adiabatic_gate_plugin_init());
    she_plugins_register(srv, mod_micro_hv_synth_plugin_init());
    she_plugins_register(srv, mod_pulsar_clock_plugin_init());
    she_plugins_register(srv, mod_vacuum_tdm_plugin_init());
    she_plugins_register(srv, mod_causal_cone_plugin_init());
    she_plugins_register(srv, mod_anyon_braid_plugin_init());
    she_plugins_register(srv, mod_holographic_mirror_plugin_init());
    she_plugins_register(srv, mod_lean_prover_plugin_init());
    she_plugins_register(srv, mod_floquet_qec_plugin_init());
    she_plugins_register(srv, mod_kramers_shaper_plugin_init());
    she_plugins_register(srv, mod_hott_kernel_plugin_init());
    she_plugins_register(srv, mod_yang_mills_plugin_init());
    she_plugins_register(srv, mod_casimir_switch_plugin_init());
    she_plugins_register(srv, mod_topos_ledger_plugin_init());
    she_plugins_register(srv, mod_string_net_plugin_init());
    she_plugins_register(srv, mod_bekenstein_buf_plugin_init());
    she_plugins_register(srv, mod_omega_prover_plugin_init());
    she_plugins_register(srv, mod_mera_router_plugin_init());
    she_plugins_register(srv, mod_schwinger_amp_plugin_init());
    she_plugins_register(srv, mod_martinlof_kernel_plugin_init());
    she_plugins_register(srv, mod_tqft_cobordism_plugin_init());
    she_plugins_register(srv, mod_symplectic_noether_plugin_init());
    she_plugins_register(srv, mod_cubical_modal_plugin_init());
    she_plugins_register(srv, mod_segal_space_plugin_init());
    she_plugins_register(srv, mod_landauer_buf_plugin_init());
    she_plugins_register(srv, mod_bisim_guard_plugin_init());
    she_plugins_register(srv, mod_operad_router_plugin_init());
    she_plugins_register(srv, mod_hawking_page_plugin_init());
    she_plugins_register(srv, mod_directed_univ_plugin_init());
    she_plugins_register(srv, mod_derived_stack_plugin_init());
    she_plugins_register(srv, mod_keldysh_buf_plugin_init());
    she_plugins_register(srv, mod_synthetic_diff_plugin_init());
    she_plugins_register(srv, mod_proxy_plugin_init());
    she_plugins_register(srv, mod_deflate_plugin_init());
    she_plugins_register(srv, mod_status_plugin_init());
    she_plugins_register(srv, mod_fastcgi_plugin_init());
    she_plugins_register(srv, mod_indexfile_plugin_init());
    she_plugins_register(srv, mod_dirlisting_plugin_init());
    she_plugins_register(srv, mod_accesslog_plugin_init());
    
    g_she_server = srv;
    return srv;
}

void she_server_free(she_server_t *srv) {
    if (!srv) return;
    
    she_server_stop(srv);
    she_plugins_cleanup(srv);
    
    if (srv->security) {
        she_security_free(srv->security);
        srv->security = NULL;
    }
    
    if (srv->fd_to_con) {
        for (int i = 0; i < srv->max_con_fds; i++) {
            if (srv->fd_to_con[i]) {
                she_connection_free(srv->fd_to_con[i]);
                srv->fd_to_con[i] = NULL;
            }
        }
        free(srv->fd_to_con);
    }
    
    if (srv->ev) {
        she_fdevent_free(srv->ev);
        srv->ev = NULL;
    }
    
    if (g_she_server == srv) g_she_server = NULL;
    free(srv);
}

int she_server_start(she_server_t *srv) {
    if (!srv) return -1;

    srv->tls_active = 0;
    if (srv->config.ssl_enabled) {
        if (she_ssl_configure(&srv->config) != 0 || !she_ssl_is_ready()) {
            fprintf(stderr, "[ERROR] TLS enabled but OpenSSL certificate/key configuration failed\n");
            return -1;
        }
        srv->tls_active = 1;
    }
    
    srv->srv_socket = she_net_create_server_socket(
        srv->config.bind_ip, 
        srv->config.port, 
        srv->config.max_connections
    );
    
    if (srv->srv_socket < 0) {
        fprintf(stderr, "[ERROR] Failed to bind to %s:%d (errno: %s)\n",
                srv->config.bind_ip, srv->config.port, strerror(errno));
        return -1;
    }
    
    if (she_fdevent_register(srv->ev, srv->srv_socket, she_server_accept_handler, srv) != 0) {
        fprintf(stderr, "[ERROR] Failed to register server socket with fdevent\n");
        close(srv->srv_socket);
        srv->srv_socket = -1;
        return -1;
    }
    
    she_fdevent_event_set(srv->ev, srv->srv_socket, SHE_FDEVENT_IN);

    if (srv->tls_active && srv->config.ssl_tls_port > 0) {
        srv->tls_socket = she_net_create_server_socket(
            srv->config.bind_ip,
            srv->config.ssl_tls_port,
            srv->config.max_connections
        );
        if (srv->tls_socket < 0) {
            fprintf(stderr, "[ERROR] Failed to bind TLS socket to %s:%d (errno: %s)\n",
                    srv->config.bind_ip, srv->config.ssl_tls_port, strerror(errno));
            she_server_stop(srv);
            return -1;
        }
        if (she_fdevent_register(srv->ev, srv->tls_socket, she_server_accept_tls_handler, srv) != 0) {
            fprintf(stderr, "[ERROR] Failed to register TLS server socket with fdevent\n");
            she_server_stop(srv);
            return -1;
        }
        she_fdevent_event_set(srv->ev, srv->tls_socket, SHE_FDEVENT_IN);
    }

    srv->is_running = 1;
    
    if (srv->config.verbose) {
        if (srv->tls_active && srv->config.ssl_tls_port > 0) {
            printf("[INFO] SHE (Secure HTTP Engine) listening on %s:%d (HTTP) and %s:%d (HTTPS TLS) (docroot: %s)\n",
                   srv->config.bind_ip, srv->config.port,
                   srv->config.bind_ip, srv->config.ssl_tls_port,
                   srv->config.document_root);
        } else {
            printf("[INFO] SHE (Secure HTTP Engine) listening on %s:%d (%s) (docroot: %s)\n",
                   srv->config.bind_ip, srv->config.port,
                   srv->tls_active ? "HTTPS TLS" : "HTTP",
                   srv->config.document_root);
        }
    }
    
    return 0;
}

void she_server_stop(she_server_t *srv) {
    if (!srv) return;
    srv->is_running = 0;
    
    if (srv->srv_socket >= 0) {
        she_fdevent_unregister(srv->ev, srv->srv_socket);
        close(srv->srv_socket);
        srv->srv_socket = -1;
    }
    if (srv->tls_socket >= 0) {
        she_fdevent_unregister(srv->ev, srv->tls_socket);
        close(srv->tls_socket);
        srv->tls_socket = -1;
    }
}

void she_server_close_connection(she_server_t *srv, she_connection_t *con) {
    if (!srv || !con) return;

    she_proxy_cleanup_connection(srv, con);
    she_fastcgi_cleanup_connection(srv, con);
    she_http2_cleanup_connection(srv, con);
    she_websocket_on_close(srv, con);

    int fd = con->fd;
    if (fd >= 0 && fd < srv->max_con_fds) {
        she_fdevent_unregister(srv->ev, fd);
        close(fd);
        srv->fd_to_con[fd] = NULL;
    }

    she_stats_dec_connection(srv);

    she_connection_free(con);
}

static void she_server_check_timeouts(she_server_t *srv) {
    time_t now = time(NULL);
    int idle_limit = srv->config.keepalive_timeout_sec > 0 ? srv->config.keepalive_timeout_sec : 15;
    int read_limit = srv->config.read_timeout_sec > 0 ? srv->config.read_timeout_sec : 10;
    if (idle_limit < read_limit) {
        read_limit = idle_limit;
    }

    for (int i = 0; i < srv->max_con_fds; i++) {
        she_connection_t *con = srv->fd_to_con[i];
        if (!con) continue;
        if (con->proxy_ctx) {
            she_proxy_check_timeout(srv, con, now, read_limit);
            continue;
        }
        if (con->fcgi_ctx) {
            she_fastcgi_check_timeout(srv, con, now, read_limit);
            continue;
        }
        if (con->is_tls && !con->tls_handshake_done &&
            (now - con->request_start_time) >= read_limit) {
            she_server_close_connection(srv, con);
        } else if (!con->is_websocket && !con->is_http2 &&
            con->state == SHE_CON_STATE_READ &&
            (!she_buffer_is_empty(con->read_buf) || con->headers_parsed) &&
            (now - con->request_start_time) >= read_limit) {
            /* Slowloris mitigation: respond 408 Request Timeout and close partial requests */
            static const char resp_408[] =
                "HTTP/1.1 408 Request Timeout\r\n"
                "Content-Length: 0\r\n"
                "Connection: close\r\n"
                "\r\n";
            if (con->ssl) {
                (void)SSL_write(con->ssl, resp_408, (int)(sizeof(resp_408) - 1));
            } else {
                ssize_t ignored = send(con->fd, resp_408, sizeof(resp_408) - 1, MSG_DONTWAIT | MSG_NOSIGNAL);
                (void)ignored;
            }
            she_server_close_connection(srv, con);
        } else if ((now - con->state_timestamp) >= idle_limit) {
            she_server_close_connection(srv, con);
        }
    }
}

int she_server_step(she_server_t *srv, int timeout_ms) {
    if (!srv || !srv->is_running) return -1;
    
    int nfds = she_fdevent_poll(srv->ev, timeout_ms);
    she_server_check_timeouts(srv);
    return nfds;
}

int she_server_hot_reload_config(she_server_t *srv, const char *conf_path) {
    if (!srv) return -1;
    she_server_config_t updated = srv->config;
    const char *path = (conf_path && conf_path[0]) ? conf_path : "she.conf";
    int loaded = she_config_load_file(&updated, path);
    if (loaded == 0) {
        srv->config.keepalive_timeout_sec = updated.keepalive_timeout_sec;
        srv->config.read_timeout_sec = updated.read_timeout_sec;
        srv->config.max_keepalive_requests = updated.max_keepalive_requests;
        srv->config.deflate_enabled = updated.deflate_enabled;
        srv->config.deflate_min_size = updated.deflate_min_size;
        srv->config.rewrite_enabled = updated.rewrite_enabled;
        snprintf(srv->config.rewrite_rules, sizeof(srv->config.rewrite_rules), "%s", updated.rewrite_rules);
        snprintf(srv->config.redirect_rules, sizeof(srv->config.redirect_rules), "%s", updated.redirect_rules);
        snprintf(srv->config.proxy_backend, sizeof(srv->config.proxy_backend), "%s", updated.proxy_backend);
        srv->config.proxy_pool_size = updated.proxy_pool_size;
        srv->config.proxy_fail_cooldown_sec = updated.proxy_fail_cooldown_sec;
        snprintf(srv->config.fastcgi_backend, sizeof(srv->config.fastcgi_backend), "%s", updated.fastcgi_backend);
        srv->config.fastcgi_fail_cooldown_sec = updated.fastcgi_fail_cooldown_sec;
        snprintf(srv->config.vhost_map, sizeof(srv->config.vhost_map), "%s", updated.vhost_map);
        srv->config.security_cfg = updated.security_cfg;
        if (srv->security) {
            srv->security->config = updated.security_cfg;
        }
        if (srv->tls_active && updated.ssl_enabled) {
            if (she_ssl_reload(&updated) == 0) {
                snprintf(srv->config.ssl_cert_file, sizeof(srv->config.ssl_cert_file), "%s", updated.ssl_cert_file);
                snprintf(srv->config.ssl_key_file, sizeof(srv->config.ssl_key_file), "%s", updated.ssl_key_file);
                snprintf(srv->config.ssl_client_ca_file, sizeof(srv->config.ssl_client_ca_file), "%s", updated.ssl_client_ca_file);
                snprintf(srv->config.ssl_crl_file, sizeof(srv->config.ssl_crl_file), "%s", updated.ssl_crl_file);
                srv->config.ssl_verify_client = updated.ssl_verify_client;
                snprintf(srv->config.ssl_require_spiffe_prefix, sizeof(srv->config.ssl_require_spiffe_prefix), "%s", updated.ssl_require_spiffe_prefix);
                srv->config.auth_mtls_allow = updated.auth_mtls_allow;
            } else {
                fprintf(stderr, "[WARN] SIGHUP TLS reload failed; keeping active SSL_CTX\n");
            }
        }
    }
    (void)she_accesslog_reopen();
    she_stats_inc_reload(srv, time(NULL));
    return loaded;
}

int she_server_drain_connections(she_server_t *srv, int max_wait_ms) {
    if (!srv) return -1;
    if (srv->srv_socket >= 0) {
        she_fdevent_unregister(srv->ev, srv->srv_socket);
        close(srv->srv_socket);
        srv->srv_socket = -1;
    }
    if (srv->tls_socket >= 0) {
        she_fdevent_unregister(srv->ev, srv->tls_socket);
        close(srv->tls_socket);
        srv->tls_socket = -1;
    }
    int elapsed = 0;
    const int step_ms = 25;
    while (srv->stats.active_connections > 0 && elapsed < max_wait_ms) {
        she_fdevent_poll(srv->ev, step_ms);
        she_server_check_timeouts(srv);
        elapsed += step_ms;
    }
    srv->is_running = 0;
    return (int)srv->stats.active_connections;
}

