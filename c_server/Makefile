CC ?= gcc
CFLAGS ?= -Wall -Wextra -O2 -D_GNU_SOURCE -std=c11
LDFLAGS ?= -lz -lssl -lcrypto
INCLUDES = -Isrc -Isrc/core -Isrc/event -Isrc/net -Isrc/http -Isrc/security -Isrc/modules

TARGET = she
COMPAT_TARGET = c_lighttpd
BUILD_DIR = build

# Source files grouped by SHE architectural subsystems
CORE_SRCS     = src/core/she_buffer.c src/core/she_chunkqueue.c src/core/she_connection.c src/core/she_server.c src/core/she_config.c
EVENT_SRCS    = src/event/she_fdevent.c
NET_SRCS      = src/net/she_net.c
HTTP_SRCS     = src/http/she_http_parser.c src/http/she_mime.c
SECURITY_SRCS = src/security/she_security.c
MODULE_SRCS   = src/modules/she_plugin.c src/modules/mod_status.c src/modules/mod_indexfile.c src/modules/mod_dirlisting.c src/modules/mod_accesslog.c src/modules/mod_auth.c src/modules/mod_vhost.c src/modules/mod_fastcgi.c src/modules/mod_deflate.c src/modules/mod_rewrite.c src/modules/mod_proxy.c src/modules/mod_websocket.c src/modules/mod_ssl.c src/modules/mod_http2.c src/modules/mod_wasm.c src/modules/mod_ebpf.c src/modules/mod_acme.c src/modules/mod_quic.c src/modules/mod_wireguard.c src/modules/mod_grpc.c src/modules/mod_ai_gateway.c src/modules/mod_raft.c src/modules/mod_otel.c src/modules/mod_dpdk.c src/modules/mod_tc_flower.c src/modules/mod_hw_mesh.c src/modules/mod_pqc.c src/modules/mod_http4.c src/modules/mod_terabit_fabric.c src/modules/mod_qkd.c src/modules/mod_nanocore.c src/modules/mod_neural_routing.c src/modules/mod_waveguide.c src/modules/mod_dtn_bundle.c src/modules/mod_planetary_grid.c src/modules/mod_self_heal.c src/modules/mod_sandbox.c src/modules/mod_metrics.c src/modules/mod_proxy_pool.c src/modules/mod_mtls.c src/modules/mod_cloud_mesh.c src/modules/mod_io_uring.c src/modules/mod_xds.c src/modules/mod_profiler.c src/modules/mod_dpu_offload.c src/modules/mod_zk_attest.c src/modules/mod_rdma.c src/modules/mod_cpo.c src/modules/mod_bbrv3.c src/modules/mod_formal_fsm.c src/modules/mod_afxdp.c src/modules/mod_federation.c src/modules/mod_replay.c src/modules/mod_enclave.c src/modules/mod_neuro_edge.c src/modules/mod_keyvault.c src/modules/mod_gpu_tee.c src/modules/mod_mldsa_mesh.c src/modules/mod_rdma_snap.c src/modules/mod_cxl_fabric.c src/modules/mod_orbital_mesh.c src/modules/mod_mpc_telemetry.c src/modules/mod_cxl_rdma.c src/modules/mod_orbital_qkd.c src/modules/mod_policy_synth.c src/modules/mod_photonic_allreduce.c src/modules/mod_tee_ledger.c src/modules/mod_chaos_governor.c src/modules/mod_photonic_hv.c src/modules/mod_threshold_bft.c src/modules/mod_carbon_sla.c src/modules/mod_zk_optical.c src/modules/mod_sovereign_migrate.c src/modules/mod_thermal_guard.c src/modules/mod_qrepeater.c src/modules/mod_photonic_sched.c src/modules/mod_verifiable_ai.c src/modules/mod_orbital_cluster.c src/modules/mod_microcode_evolve.c src/modules/mod_bio_quorum.c src/modules/mod_agi_fabric.c src/modules/mod_silicon_heal.c src/modules/mod_zk_invariance.c src/modules/mod_cryo_switch.c src/modules/mod_lagrange_relay.c src/modules/mod_cheri_mte.c src/modules/mod_swarm_beam.c src/modules/mod_neutrino_ledger.c src/modules/mod_rtl_equiv.c src/modules/mod_oort_lens.c src/modules/mod_adiabatic_gate.c src/modules/mod_micro_hv_synth.c src/modules/mod_pulsar_clock.c src/modules/mod_vacuum_tdm.c src/modules/mod_causal_cone.c src/modules/mod_anyon_braid.c src/modules/mod_holographic_mirror.c src/modules/mod_lean_prover.c src/modules/mod_floquet_qec.c src/modules/mod_kramers_shaper.c src/modules/mod_hott_kernel.c src/modules/mod_yang_mills.c src/modules/mod_casimir_switch.c src/modules/mod_topos_ledger.c src/modules/mod_string_net.c src/modules/mod_bekenstein_buf.c src/modules/mod_omega_prover.c src/modules/mod_mera_router.c src/modules/mod_schwinger_amp.c src/modules/mod_martinlof_kernel.c src/modules/mod_tqft_cobordism.c src/modules/mod_symplectic_noether.c src/modules/mod_cubical_modal.c src/modules/mod_segal_space.c src/modules/mod_landauer_buf.c src/modules/mod_bisim_guard.c src/modules/mod_operad_router.c src/modules/mod_hawking_page.c src/modules/mod_directed_univ.c src/modules/mod_derived_stack.c src/modules/mod_keldysh_buf.c src/modules/mod_synthetic_diff.c
MAIN_SRC      = src/main.c
TEST_SRC      = tests/she_unit_tests.c
TEST_BIN      = $(BUILD_DIR)/she_tests
ASAN_BIN      = $(BUILD_DIR)/she_tests_asan

SRCS = $(CORE_SRCS) $(EVENT_SRCS) $(NET_SRCS) $(HTTP_SRCS) $(SECURITY_SRCS) $(MODULE_SRCS) $(MAIN_SRC)
LIB_SRCS = $(CORE_SRCS) $(EVENT_SRCS) $(NET_SRCS) $(HTTP_SRCS) $(SECURITY_SRCS) $(MODULE_SRCS)
OBJS = $(patsubst src/%.c, $(BUILD_DIR)/%.o, $(SRCS))
LIB_OBJS = $(patsubst src/%.c, $(BUILD_DIR)/%.o, $(LIB_SRCS))

.PHONY: all clean run test asan

all: $(TARGET) $(COMPAT_TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $(OBJS) $(LDFLAGS)
	@chmod +x $(TARGET)
	@echo "Build complete: $(TARGET) (SHE - Secure HTTP Engine)"

$(COMPAT_TARGET): $(TARGET)
	@ln -sf $(TARGET) $(COMPAT_TARGET)
	@echo "Created compatibility symlink: $(COMPAT_TARGET) -> $(TARGET)"

$(BUILD_DIR)/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

clean:
	rm -rf $(BUILD_DIR) $(TARGET) $(COMPAT_TARGET)
	@echo "Cleaned build artifacts."

run: $(TARGET)
	./$(TARGET) -p 8899 -d ./www -v

$(TEST_BIN): $(LIB_OBJS) $(TEST_SRC)
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $(LIB_OBJS) $(TEST_SRC) $(LDFLAGS)

test: $(TARGET) $(TEST_BIN)
	./$(TEST_BIN)
	./$(TARGET) -h >/dev/null

asan: $(LIB_SRCS) $(TEST_SRC)
	@mkdir -p $(BUILD_DIR)
	$(CC) -Wall -Wextra -g -O1 -fsanitize=address,undefined -D_GNU_SOURCE -std=c11 $(INCLUDES) -o $(ASAN_BIN) $(LIB_SRCS) $(TEST_SRC) $(LDFLAGS)
	ASAN_OPTIONS=detect_leaks=1 ./$(ASAN_BIN)

