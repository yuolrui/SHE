import React, { useState, useEffect, useCallback } from 'react';
import {
  Activity,
  RefreshCw,
  ShieldCheck,
  Server,
  Network,
  Lock,
  Cpu,
  RotateCw,
  CheckCircle2,
  AlertTriangle,
  Zap,
  Container,
  Layers,
  Sparkles,
} from 'lucide-react';
import { openStudioAuthModal, studioFetch } from '../lib/studioAuth';

interface MetricsSnapshot {
  scrapes_total: number;
  uptime_seconds: number;
  plugins_loaded: number;
  connections_total: number;
  connections_active: number;
  requests_total: number;
  bytes_read_total: number;
  bytes_written_total: number;
  config_reloads_total: number;
  security_rate_blocks_total: number;
  security_host_rejections_total: number;
  http_status_200: number;
  http_status_401: number;
  http_status_404: number;
  http_status_429: number;
}

interface SelfHealSnapshot {
  supervisor_id: string;
  auto_heal_enabled: boolean;
  health_checks_passed: number;
  anomalies_recovered: number;
  fd_leaks_prevented: number;
  config_reloads: number;
  graceful_drain_ready: boolean;
  sighup_reload_armed: boolean;
}

interface SandboxSnapshot {
  profile_name: string;
  proc_seccomp_mode: number;
  proc_no_new_privs: number;
  landlock_abi_version: number;
  allowed_syscalls_count: number;
  blocked_syscalls_count: number;
  audit_runs: number;
  formal_tests_verified: boolean;
}

interface ProxySlot {
  slot_id: number;
  backend: string;
  in_use: boolean;
  sockmap: boolean;
  reused: number;
  bytes_spliced: number;
}

interface ProxyPoolSnapshot {
  pool_name: string;
  slot_count: number;
  total_acquires: number;
  pool_hits: number;
  pool_misses: number;
  hit_ratio_pct: number;
  slots: ProxySlot[];
}

interface MtlsSnapshot {
  verify_client_mode: string;
  ca_file: string;
  spiffe_prefix: string;
  require_client_cert: boolean;
  auth_mtls_allow: boolean;
  certs_verified: number;
  certs_rejected: number;
  last_subject: string;
  last_spiffe_id: string;
  last_sha256_fp: string;
}

interface SslStatusSnapshot {
  module: string;
  status: string;
  listener_tls: boolean;
  tls_port: number;
  cert_loaded: boolean;
  connection_encrypted: boolean;
  mtls_verify_mode?: string;
  mtls_ca_loaded?: boolean;
  crl_loaded?: boolean;
  tls_reloads?: number;
  connection_mtls_verified?: boolean;
  tls_termination: string;
  openssl_version: string;
  min_tls_version: string;
  max_tls_version: string;
  alpn_protocols: string[];
}

interface CloudMeshSnapshot {
  status: string;
  cluster_id: string;
  container_image: string;
  namespace: string;
  plugins_ready: number;
  active_connections: number;
  probes_served: number;
}

interface IoUringSnapshot {
  ring_id: string;
  sq_entries: number;
  cq_entries: number;
  registered_fixed_buffers: number;
  sqpoll_enabled: boolean;
  submissions_total: number;
  completions_total: number;
  zero_copy_send_bytes: number;
  syscall_batches_saved: number;
}

interface XdsRegion {
  region_id: string;
  endpoint: string;
  primary_pct: number;
  canary_pct: number;
  rtt_ms: number;
  circuit_open: boolean;
  routed_requests: number;
}

interface XdsSnapshot {
  control_plane_uri: string;
  snapshot_version: number;
  nonce: string;
  sync_count: number;
  regions: XdsRegion[];
}

interface ProfilerHotspot {
  stack: string;
  samples: number;
  cpu_pct: number;
}

interface ProfilerSnapshot {
  alertmanager_sink: string;
  alert_state: string;
  sample_freq_hz: number;
  total_samples: number;
  captures_run: number;
  hotspots: ProfilerHotspot[];
}

interface DpuFlow {
  flow_id: number;
  policy: string;
  packets: number;
  hw_active: boolean;
}

interface DpuSnapshot {
  dpu_device: string;
  arm_cores: number;
  waf_regex_rules: number;
  total_flows_offloaded: number;
  total_packets_fastpathed: number;
  flows: DpuFlow[];
}

interface ZkSnapshot {
  circuit_id: string;
  curve: string;
  proofs_generated: number;
  proofs_verified: number;
  avg_verify_us: number;
  last_claim: string;
  last_commitment_hex: string;
}

interface RdmaQp {
  qp_num: number;
  remote_rack: string;
  remote_rkey: string;
  dma_bytes: number;
  wr_posted: number;
}

interface RdmaSnapshot {
  hca_device: string;
  transport: string;
  link_gbps: number;
  total_wr_completed: number;
  total_dma_bytes: number;
  qps: RdmaQp[];
}

interface CpoLane {
  lane_id: number;
  wavelength_nm: number;
  tx_power_dbm: number;
  gbps: number;
  frames_switched: number;
  locked: boolean;
}

interface CpoSnapshot {
  fabric_name: string;
  total_lanes: number;
  aggregate_gbps: number;
  tuning_ops: number;
  avg_ber_exponent: number;
  lanes: CpoLane[];
}

interface BbrFlow {
  flow_id: number;
  phase: string;
  min_rtt_us: number;
  btlbw_mbps: number;
  pacing_gain: number;
  pacing_rate_bps: number;
  loss_rate_pct: number;
}

interface BbrSnapshot {
  algorithm: string;
  active_flows: number;
  total_pacing_updates: number;
  microbursts_smoothed: number;
  flows: BbrFlow[];
}

interface FormalSnapshot {
  solver_engine: string;
  invariants_checked: number;
  violations_detected: number;
  proof_runs: number;
  last_verdict: string;
  last_proof_digest: string;
}

interface AfxdpRing {
  ifname: string;
  queue_id: number;
  umem_frames: number;
  rx_packets: number;
  tx_packets: number;
  recycled: number;
  zero_copy: boolean;
}

interface AfxdpSnapshot {
  mode: string;
  frame_size: number;
  total_umem_frames: number;
  total_zero_copy_pkts: number;
  rings: AfxdpRing[];
}

interface FedCluster {
  cluster_id: string;
  region: string;
  status: string;
  sla_ms: number;
  epoch: number;
  policy_digest: string;
}

interface FederationSnapshot {
  mesh_id: string;
  global_epoch: number;
  failovers_executed: number;
  clusters: FedCluster[];
}

interface ReplayEvent {
  seq: number;
  method: string;
  path: string;
  status: number;
  trace_hash: string;
}

interface ReplaySnapshot {
  engine_name: string;
  events_recorded: number;
  replays_verified: number;
  recent_events: ReplayEvent[];
}

interface EnclaveSnapshot {
  module: string;
  version: string;
  tee_platform: string;
  tcb_version: string;
  debug_disabled: boolean;
  quotes_verified: number;
  quotes_rejected: number;
  last_nonce: string;
  last_measurement_hex: string;
}

interface NeuroNeuron {
  flow_id: number;
  isi_us: number;
  membrane_mv: number;
  verdict: string;
}

interface NeuroSnapshot {
  module: string;
  version: string;
  model_name: string;
  fire_threshold_mv: number;
  spikes_evaluated: number;
  anomalies_fired: number;
  neurons: NeuroNeuron[];
}

interface KeyvaultSnapshot {
  module: string;
  version: string;
  vault_name: string;
  sealing_cipher: string;
  sealed_keys_total: number;
  rotation_epoch: number;
  last_tenant: string;
  last_sealed_key_id: string;
}

interface GpuTeeDev {
  device_id: number;
  gpu_arch: string;
  model_tag: string;
  vram_gb: number;
  nvlink_isolated: boolean;
  context_digest: string;
}

interface GpuTeeSnapshot {
  module: string;
  version: string;
  driver_mode: string;
  contexts_attested: number;
  attest_rejections: number;
  devices: GpuTeeDev[];
}

interface MldsaSnapshot {
  module: string;
  version: string;
  suite_name: string;
  pqc_standard: string;
  envelopes_verified: number;
  envelopes_rejected: number;
  last_signer: string;
  last_signature_hex: string;
}

interface RdmaSnapEntry {
  snap_id: string;
  region: string;
  state_seq: number;
  merkle_root: string;
}

interface RdmaSnapSnapshot {
  module: string;
  version: string;
  transport: string;
  snapshots_committed: number;
  bytes_replicated: number;
  snapshots: RdmaSnapEntry[];
}

interface CxlPoolEntry {
  pool_id: number;
  label: string;
  capacity_gb: number;
  allocated_bytes: number;
  access_ns: number;
  coherent_cache: boolean;
}

interface CxlFabricSnapshot {
  module: string;
  version: string;
  cxl_spec: string;
  total_alloc_ops: number;
  total_alloc_bytes: number;
  last_fabric_addr: string;
  pools: CxlPoolEntry[];
}

interface OrbitalLinkEntry {
  sat_id: string;
  orbit_shell: string;
  doppler_khz: number;
  snr_db: number;
  link_gbps: number;
  wave_lock: string;
}

interface OrbitalMeshSnapshot {
  module: string;
  version: string;
  constellation_id: string;
  frames_relayed: number;
  doppler_resyncs: number;
  links: OrbitalLinkEntry[];
}

interface MpcTelemetrySnapshot {
  module: string;
  version: string;
  protocol_name: string;
  party_quorum: number;
  rounds_aggregated: number;
  cumulative_blinded_sum: number;
  last_cohort: string;
  last_transcript_hex: string;
}

interface CxlRdmaBridgeEntry {
  bridge_id: number;
  src_pool: number;
  remote_rack: number;
  bytes_bridged: number;
  rtt_ns: number;
  coherent_rkey: string;
}

interface CxlRdmaSnapshot {
  module: string;
  version: string;
  bridge_fabric: string;
  link_gbps: number;
  total_transfers: number;
  total_bytes_bridged: number;
  last_rkey: string;
  bridges: CxlRdmaBridgeEntry[];
}

interface OrbitalQkdRelayEntry {
  sat_id: string;
  ground_station: string;
  qber_bps: number;
  key_sha256: string;
}

interface OrbitalQkdSnapshot {
  module: string;
  version: string;
  protocol: string;
  handoffs_completed: number;
  handoffs_rejected: number;
  photon_key_bits_pool: number;
  last_sat: string;
  last_ground: string;
  last_qber_bps: number;
  last_key_sha256: string;
  relays: OrbitalQkdRelayEntry[];
}

interface PolicySynthEntry {
  intent: string;
  ebpf_insns: number;
  proof_sha256: string;
}

interface PolicySynthSnapshot {
  module: string;
  version: string;
  verifier_engine: string;
  policies_synthesized: number;
  policies_rejected: number;
  avg_ebpf_insns: number;
  last_intent: string;
  last_proof_sha256: string;
  policies: PolicySynthEntry[];
}

interface PhotonicRingEntry {
  ring_id: number;
  topology: string;
  ranks: number;
  wavelength_gbps: number;
  bytes_reduced: number;
  last_step_ns: number;
}

interface PhotonicAllReduceSnapshot {
  module: string;
  version: string;
  fabric_name: string;
  total_steps: number;
  total_tensor_bytes: number;
  last_ring_id: number;
  last_step_ns: number;
  rings: PhotonicRingEntry[];
}

interface TeeLedgerEntry {
  seq: number;
  actor: string;
  event_digest: string;
  merkle_root: string;
}

interface TeeLedgerSnapshot {
  module: string;
  version: string;
  ledger_id: string;
  entries_committed: number;
  entries_rejected: number;
  latest_merkle_root: string;
  recent: TeeLedgerEntry[];
}

interface ChaosDrillEntry {
  fault_type: string;
  target_pct: number;
  recovery_us: number;
  verdict: string;
}

interface ChaosGovernorSnapshot {
  module: string;
  version: string;
  governor_id: string;
  blast_radius_cap_pct: number;
  injections_run: number;
  injections_blocked: number;
  zero_loss_recoveries: number;
  last_recovery_us: number;
  last_fault: string;
  drills: ChaosDrillEntry[];
}

interface PhotonicHvSliceEntry {
  slice_idx: number;
  tenant_id: number;
  isolation_mode: string;
  pages_allocated: number;
  latency_ns: number;
  vfabric_id: string;
}

interface PhotonicHvSnapshot {
  module: string;
  version: string;
  hypervisor_id: string;
  total_slices: number;
  total_pages_sliced: number;
  last_tenant_id: number;
  last_vfabric_id: string;
  slices: PhotonicHvSliceEntry[];
}

interface BftCheckpointEntry {
  epoch_id: string;
  quorum: number;
  sig_hex: string;
}

interface ThresholdBftSnapshot {
  module: string;
  version: string;
  suite_id: string;
  checkpoints_sealed: number;
  checkpoints_rejected: number;
  last_quorum: number;
  last_epoch_id: string;
  last_sig_hex: string;
  checkpoints: BftCheckpointEntry[];
}

interface CarbonRegionEntry {
  region: string;
  gco2_kwh: number;
  mw_allocated: number;
  sla_tier: string;
}

interface CarbonSlaSnapshot {
  module: string;
  version: string;
  optimizer_id: string;
  routing_decisions: number;
  throttled_events: number;
  avg_gco2_kwh: number;
  last_region: string;
  last_tier: string;
  regions: CarbonRegionEntry[];
}

interface ZkOpticalLaneEntry {
  lambda_id: number;
  band_nm: string;
  policy_tag: string;
  switch_ps: number;
  proof_hex: string;
}

interface ZkOpticalSnapshot {
  module: string;
  version: string;
  switch_id: string;
  frames_proven: number;
  proofs_rejected: number;
  last_lambda_id: number;
  last_policy_tag: string;
  last_proof_hex: string;
  lanes: ZkOpticalLaneEntry[];
}

interface SovereignCorridorEntry {
  src_enclave: string;
  dst_enclave: string;
  migration_us: number;
  attestation_mode: string;
}

interface SovereignMigrateSnapshot {
  module: string;
  version: string;
  mesh_id: string;
  total_migrations: number;
  rejected_migrations: number;
  last_migration_us: number;
  last_src: string;
  last_dst: string;
  corridors: SovereignCorridorEntry[];
}

interface ThermalRackEntry {
  rack_id: number;
  temp_mc: number;
  watts: number;
  action: string;
}

interface ThermalGuardSnapshot {
  module: string;
  version: string;
  guard_id: string;
  telemetry_checks: number;
  throttle_triggers: number;
  fault_halts: number;
  last_rack_id: number;
  last_action: string;
  racks: ThermalRackEntry[];
}

interface QRepeaterLinkEntry {
  hop_a: string;
  hop_b: string;
  fidelity_bps: number;
  bell_pairs_sec: number;
  state: string;
}

interface QRepeaterSnapshot {
  module: string;
  version: string;
  broker_id: string;
  swaps_completed: number;
  swaps_rejected: number;
  last_fidelity_bps: number;
  last_hop_a: string;
  last_hop_b: string;
  links: QRepeaterLinkEntry[];
}

interface PhotonicSlotEntry {
  slot_idx: number;
  lane_name: string;
  slot_ns: number;
  workload_id: number;
  jitter_ps: number;
}

interface PhotonicSchedSnapshot {
  module: string;
  version: string;
  kernel_id: string;
  ticks_scheduled: number;
  ticks_rejected: number;
  last_slot_ns: number;
  last_workload_id: number;
  last_jitter_ps: number;
  slots: PhotonicSlotEntry[];
}

interface VerifiableAiReceiptEntry {
  seq: number;
  model_id: string;
  prompt_hash: string;
  receipt_hex: string;
}

interface VerifiableAiSnapshot {
  module: string;
  version: string;
  prover_id: string;
  receipts_issued: number;
  receipts_rejected: number;
  last_model_id: string;
  latest_receipt_hex: string;
  receipts: VerifiableAiReceiptEntry[];
}

interface OrbitalClusterNodeEntry {
  cluster_id: string;
  step_id: number;
  solar_kw: number;
  goodput_gbps: number;
  state: string;
}

interface OrbitalClusterSnapshot {
  module: string;
  version: string;
  controller_id: string;
  syncs_completed: number;
  syncs_rejected: number;
  last_step_id: number;
  last_goodput_gbps: number;
  last_cluster_id: string;
  clusters: OrbitalClusterNodeEntry[];
}

interface MicrocodeStageEntry {
  stage_name: string;
  target_ps: number;
  gates_synthesized: number;
  bitstream_hex: string;
}

interface MicrocodeEvolveSnapshot {
  module: string;
  version: string;
  synth_id: string;
  generations_verified: number;
  unsafe_rejected: number;
  last_target_ps: number;
  last_stage_name: string;
  last_bitstream_hex: string;
  stages: MicrocodeStageEntry[];
}

interface BioQuorumOpEntry {
  op_id: string;
  signers: number;
  seal_hex: string;
}

interface BioQuorumSnapshot {
  module: string;
  version: string;
  governor_id: string;
  ops_authorized: number;
  ops_denied: number;
  last_signers: number;
  last_op_id: string;
  last_seal_hex: string;
  ops: BioQuorumOpEntry[];
}

interface AgiFabricNodeEntry {
  region: string;
  tensor_id: number;
  coherence_bps: number;
  route_hex: string;
}

interface AgiFabricSnapshot {
  module: string;
  version: string;
  fabric_id: string;
  dispatches_completed: number;
  boundary_blocks: number;
  last_tensor_id: number;
  last_region: string;
  last_route_hex: string;
  nodes: AgiFabricNodeEntry[];
}

interface SiliconDieEntry {
  die_id: number;
  lane_idx: number;
  eye_margin_mv: number;
  skew_fs: number;
  state: string;
}

interface SiliconHealSnapshot {
  module: string;
  version: string;
  healer_id: string;
  recoveries_completed: number;
  fault_rejections: number;
  last_die_id: number;
  last_lane_idx: number;
  last_margin_mv: number;
  last_skew_fs: number;
  dies: SiliconDieEntry[];
}

interface ZkInvarianceEntry {
  invariant_id: string;
  epoch_id: number;
  proof_hex: string;
}

interface ZkInvarianceSnapshot {
  module: string;
  version: string;
  prover_id: string;
  proofs_verified: number;
  drift_blocked: number;
  last_epoch_id: number;
  last_invariant_id: string;
  last_proof_hex: string;
  proofs: ZkInvarianceEntry[];
}

interface CryoSwitchBankEntry {
  cryo_bank: number;
  kelvin_mk: number;
  bandwidth_gbps: number;
  state: string;
}

interface CryoSwitchSnapshot {
  module: string;
  version: string;
  controller_id: string;
  switches_completed: number;
  thermal_rejections: number;
  last_bank: number;
  last_kelvin_mk: number;
  last_bw_gbps: number;
  banks: CryoSwitchBankEntry[];
}

interface LagrangeRelayStationEntry {
  station_id: string;
  frame_id: number;
  link_snr_db: number;
  seal_hex: string;
}

interface LagrangeRelaySnapshot {
  module: string;
  version: string;
  scheduler_id: string;
  frames_relayed: number;
  frames_rejected: number;
  last_frame_id: number;
  last_station_id: string;
  last_seal_hex: string;
  stations: LagrangeRelayStationEntry[];
}

interface CheriMteCapEntry {
  region_tag: string;
  base_addr: number;
  cap_len: number;
  cap_hex: string;
}

interface CheriMteSnapshot {
  module: string;
  version: string;
  engine_id: string;
  caps_sealed: number;
  bounds_trapped: number;
  last_base_addr: number;
  last_cap_len: number;
  last_region_tag: string;
  last_cap_hex: string;
  caps: CheriMteCapEntry[];
}

interface SwarmBeamNodeEntry {
  node_id: string;
  au_millidist: number;
  bandwidth_bps: number;
  state: string;
}

interface SwarmBeamSnapshot {
  module: string;
  version: string;
  controller_id: string;
  beams_steered: number;
  beam_rejections: number;
  last_au_millidist: number;
  last_bw_bps: number;
  last_node_id: string;
  nodes: SwarmBeamNodeEntry[];
}

interface NeutrinoShardEntry {
  shard_id: string;
  seq_id: number;
  tmr_votes: number;
  hash_hex: string;
}

interface NeutrinoLedgerSnapshot {
  module: string;
  version: string;
  ledger_id: string;
  commits_verified: number;
  seu_corrected: number;
  last_seq_id: number;
  last_shard_id: string;
  last_hash_hex: string;
  shards: NeutrinoShardEntry[];
}

interface RtlUnitEntry {
  unit_id: string;
  cycle_id: number;
  gate_count: number;
  digest_hex: string;
}

interface RtlEquivSnapshot {
  module: string;
  version: string;
  verifier_id: string;
  proofs_passed: number;
  mismatches_trapped: number;
  last_cycle_id: number;
  last_unit_id: string;
  last_digest_hex: string;
  units: RtlUnitEntry[];
}

interface OortLensBeaconEntry {
  beacon_id: string;
  arcsec_offset: number;
  snr_db: number;
  state: string;
}

interface OortLensSnapshot {
  module: string;
  version: string;
  tracker_id: string;
  alignments_locked: number;
  doppler_rejects: number;
  last_arcsec_offset: number;
  last_snr_db: number;
  last_beacon_id: string;
  beacons: OortLensBeaconEntry[];
}

interface AdiabaticRailEntry {
  rail_id: number;
  pj_budget: number;
  ops_budget: number;
  state: string;
}

interface AdiabaticGateSnapshot {
  module: string;
  version: string;
  governor_id: string;
  budgets_enforced: number;
  dissipation_faults: number;
  last_rail_id: number;
  last_pj_budget: number;
  last_ops_budget: number;
  rails: AdiabaticRailEntry[];
}

interface MicroHvCapsuleEntry {
  domain_id: string;
  lemma_id: number;
  proof_depth: number;
  proof_hex: string;
}

interface MicroHvSynthSnapshot {
  module: string;
  version: string;
  synth_id: string;
  capsules_proved: number;
  unsound_rejected: number;
  last_lemma_id: number;
  last_domain_id: string;
  last_proof_hex: string;
  capsules: MicroHvCapsuleEntry[];
}

interface PulsarClockEntry {
  pulsar_id: string;
  mjd_ticks: number;
  jitter_as: number;
  state: string;
}

interface PulsarClockSnapshot {
  module: string;
  version: string;
  tracker_id: string;
  syncs_locked: number;
  drift_rejects: number;
  last_mjd_ticks: number;
  last_jitter_as: number;
  last_pulsar_id: string;
  clocks: PulsarClockEntry[];
}

interface VacuumTdmChannelEntry {
  channel_id: number;
  squeeze_db: number;
  slots_hz: number;
  state: string;
}

interface VacuumTdmSnapshot {
  module: string;
  version: string;
  arbiter_id: string;
  slots_allocated: number;
  decoherence_rejects: number;
  last_channel_id: number;
  last_squeeze_db: number;
  last_slots_hz: number;
  channels: VacuumTdmChannelEntry[];
}

interface CausalConeEpochEntry {
  epoch_id: string;
  causal_seq: number;
  cone_hops: number;
  seal_hex: string;
}

interface CausalConeSnapshot {
  module: string;
  version: string;
  ledger_id: string;
  commits_sealed: number;
  acausal_rejected: number;
  last_causal_seq: number;
  last_epoch_id: string;
  last_seal_hex: string;
  epochs: CausalConeEpochEntry[];
}

interface AnyonBraidEntry {
  braid_id: string;
  topological_charge: number;
  braid_depth: number;
  unitary_hex: string;
}

interface AnyonBraidSnapshot {
  module: string;
  version: string;
  braider_id: string;
  braids_sealed: number;
  decoherence_traps: number;
  last_charge: number;
  last_braid_id: string;
  last_unitary_hex: string;
  braids: AnyonBraidEntry[];
}

interface HolographicBoundaryEntry {
  boundary_id: string;
  entropy_bits: number;
  bulk_addr: string;
  state: string;
}

interface HolographicMirrorSnapshot {
  module: string;
  version: string;
  controller_id: string;
  mirrors_synced: number;
  entropy_violations: number;
  last_entropy_bits: number;
  last_bulk_addr: string;
  last_boundary_id: string;
  boundaries: HolographicBoundaryEntry[];
}

interface LeanTheoremEntry {
  theorem_id: string;
  proof_steps: number;
  axioms_used: number;
  cert_hex: string;
}

interface LeanProverSnapshot {
  module: string;
  version: string;
  prover_id: string;
  theorems_proved: number;
  unsound_blocked: number;
  last_proof_steps: number;
  last_theorem_id: string;
  last_cert_hex: string;
  theorems: LeanTheoremEntry[];
}

interface FloquetLatticeEntry {
  lattice_id: string;
  round_id: number;
  threshold_bps: number;
  state: string;
}

interface FloquetQecSnapshot {
  module: string;
  version: string;
  controller_id: string;
  rounds_stabilized: number;
  syndrome_traps: number;
  last_round_id: number;
  last_threshold_bps: number;
  last_lattice_id: string;
  lattices: FloquetLatticeEntry[];
}

interface KramersBandEntry {
  band_id: number;
  group_index_milli: number;
  bw_thz: number;
  state: string;
}

interface KramersShaperSnapshot {
  module: string;
  version: string;
  shaper_id: string;
  waves_shaped: number;
  dispersion_faults: number;
  last_band_id: number;
  last_group_index_milli: number;
  last_bw_thz: number;
  bands: KramersBandEntry[];
}

interface HottPathEntry {
  path_id: string;
  transport_id: number;
  universe_level: number;
  equiv_hex: string;
}

interface HottKernelSnapshot {
  module: string;
  version: string;
  prover_id: string;
  paths_proved: number;
  incoherent_blocked: number;
  last_transport_id: number;
  last_path_id: string;
  last_equiv_hex: string;
  paths: HottPathEntry[];
}

interface YangMillsFluxEntry {
  flux_id: string;
  gauge_rank: number;
  bw_gbps: number;
  state: string;
}

interface YangMillsSnapshot {
  module: string;
  version: string;
  router_id: string;
  flux_confined: number;
  gauge_violations: number;
  last_gauge_rank: number;
  last_bw_gbps: number;
  last_flux_id: string;
  fluxes: YangMillsFluxEntry[];
}

interface CasimirCavityEntry {
  cavity_id: number;
  gap_nm: number;
  switch_ps: number;
  state: string;
}

interface CasimirSwitchSnapshot {
  module: string;
  version: string;
  switch_id: string;
  actuations_total: number;
  vacuum_faults: number;
  last_cavity_id: number;
  last_gap_nm: number;
  last_switch_ps: number;
  cavities: CasimirCavityEntry[];
}

interface ToposSiteEntry {
  site_id: string;
  cohomology_epoch: number;
  sheaf_sections: number;
  digest_hex: string;
}

interface ToposLedgerSnapshot {
  module: string;
  version: string;
  consensus_id: string;
  sheaves_glued: number;
  obstruction_traps: number;
  last_epoch: number;
  last_site_id: string;
  last_digest_hex: string;
  sites: ToposSiteEntry[];
}

interface StringNetStrandEntry {
  strand_id: string;
  fusion_rank: number;
  bandwidth_bps: number;
  state: string;
}

interface StringNetSnapshot {
  module: string;
  version: string;
  fabric_id: string;
  fusions_completed: number;
  braid_faults: number;
  last_fusion_rank: number;
  last_bps: number;
  last_strand_id: string;
  strands: StringNetStrandEntry[];
}

interface BekensteinRingEntry {
  ring_id: number;
  entropy_bits: number;
  retained_pkts: number;
  state: string;
}

interface BekensteinBufSnapshot {
  module: string;
  version: string;
  buffer_id: string;
  absorptions_total: number;
  horizon_overflows: number;
  last_ring_id: number;
  last_entropy_bits: number;
  last_retained_pkts: number;
  rings: BekensteinRingEntry[];
}

interface OmegaAxiomEntry {
  axiom_id: string;
  ord_epoch: number;
  fixed_depth: number;
  cert_hex: string;
}

interface OmegaProverSnapshot {
  module: string;
  version: string;
  prover_id: string;
  proofs_fixed: number;
  paradox_traps: number;
  last_ord_epoch: number;
  last_axiom_id: string;
  last_cert_hex: string;
  axioms: OmegaAxiomEntry[];
}

interface MeraTensorEntry {
  tensor_id: string;
  scale_depth: number;
  throughput_gbps: number;
  state: string;
}

interface MeraRouterSnapshot {
  module: string;
  version: string;
  fabric_id: string;
  renorm_steps_total: number;
  entanglement_faults: number;
  last_scale_depth: number;
  last_gbps: number;
  last_tensor_id: string;
  tensors: MeraTensorEntry[];
}

interface SchwingerCavityEntry {
  cavity_id: number;
  field_kv_m: number;
  gain_mbps: number;
  state: string;
}

interface SchwingerAmpSnapshot {
  module: string;
  version: string;
  matrix_id: string;
  amplifications_total: number;
  pair_breakdown_traps: number;
  last_cavity_id: number;
  last_field_kv_m: number;
  last_gain_mbps: number;
  cavities: SchwingerCavityEntry[];
}

interface MartinLofJudgmentEntry {
  term_id: string;
  univ_epoch: number;
  universe_level: number;
  proof_hex: string;
}

interface MartinLofKernelSnapshot {
  module: string;
  version: string;
  prover_id: string;
  terms_checked: number;
  universe_violations: number;
  last_univ_epoch: number;
  last_term_id: string;
  last_proof_hex: string;
  judgments: MartinLofJudgmentEntry[];
}

interface TqftManifoldEntry {
  manifold_id: string;
  genus: number;
  throughput_gbps: number;
  state: string;
}

interface TqftCobordismSnapshot {
  module: string;
  version: string;
  fabric_id: string;
  gluings_completed: number;
  cobordism_tears: number;
  last_genus: number;
  last_gbps: number;
  last_manifold_id: string;
  manifolds: TqftManifoldEntry[];
}

interface SymplecticOrbitEntry {
  manifold_dim: number;
  flux_quanta: number;
  invariant_kbps: number;
  state: string;
}

interface SymplecticNoetherSnapshot {
  module: string;
  version: string;
  router_id: string;
  cycles_conserved: number;
  liouville_drifts: number;
  last_manifold_dim: number;
  last_flux_quanta: number;
  last_invariant_kbps: number;
  orbits: SymplecticOrbitEntry[];
}

interface CubicalModalityEntry {
  modality_id: string;
  epoch: number;
  kan_dim: number;
  proof_hex: string;
}

interface CubicalModalSnapshot {
  module: string;
  version: string;
  prover_id: string;
  coherences_proved: number;
  modality_faults: number;
  last_epoch: number;
  last_modality_id: string;
  last_proof_hex: string;
  modalities: CubicalModalityEntry[];
}

interface SegalGroupoidEntry {
  groupoid_id: string;
  simplex_dim: number;
  throughput_gbps: number;
  state: string;
}

interface SegalSpaceSnapshot {
  module: string;
  version: string;
  fabric_id: string;
  simplices_routed: number;
  horn_filler_faults: number;
  last_simplex_dim: number;
  last_gbps: number;
  last_groupoid_id: string;
  groupoids: SegalGroupoidEntry[];
}

interface LandauerGateEntry {
  gate_id: number;
  entropy_pj: number;
  ballistic_mpps: number;
  state: string;
}

interface LandauerBufSnapshot {
  module: string;
  version: string;
  array_id: string;
  reversible_ops: number;
  erasure_heat_traps: number;
  last_gate_id: number;
  last_entropy_pj: number;
  last_ballistic_mpps: number;
  gates: LandauerGateEntry[];
}

interface BisimStreamEntry {
  stream_id: string;
  coind_epoch: number;
  guard_depth: number;
  proof_hex: string;
}

interface BisimGuardSnapshot {
  module: string;
  version: string;
  verifier_id: string;
  bisims_proved: number;
  guard_violations: number;
  last_coind_epoch: number;
  last_stream_id: string;
  last_proof_hex: string;
  streams: BisimStreamEntry[];
}

interface OperadTreeEntry {
  operad_id: string;
  arity: number;
  throughput_gbps: number;
  state: string;
}

interface OperadRouterSnapshot {
  module: string;
  version: string;
  fabric_id: string;
  trees_routed: number;
  dendroid_faults: number;
  last_arity: number;
  last_gbps: number;
  last_operad_id: string;
  operads: OperadTreeEntry[];
}

interface HawkingHorizonEntry {
  horizon_id: number;
  temp_mk: number;
  bulk_mpps: number;
  state: string;
}

interface HawkingPageSnapshot {
  module: string;
  version: string;
  balancer_id: string;
  phase_shifts_total: number;
  thermal_collapses: number;
  last_horizon_id: number;
  last_temp_mk: number;
  last_bulk_mpps: number;
  horizons: HawkingHorizonEntry[];
}

interface DirectedCatEntry {
  cat_id: string;
  epoch: number;
  hom_dim: number;
  proof_hex: string;
}

interface DirectedUnivSnapshot {
  module: string;
  version: string;
  prover_id: string;
  functors_proved: number;
  functor_violations: number;
  last_epoch: number;
  last_cat_id: string;
  last_proof_hex: string;
  categories: DirectedCatEntry[];
}

interface DerivedStackEntry {
  stack_id: string;
  cotangent_dim: number;
  throughput_gbps: number;
  state: string;
}

interface DerivedStackSnapshot {
  module: string;
  version: string;
  fabric_id: string;
  stacks_routed: number;
  descent_faults: number;
  last_cotangent_dim: number;
  last_gbps: number;
  last_stack_id: string;
  stacks: DerivedStackEntry[];
}

interface KeldyshContourEntry {
  contour_id: number;
  action_fj: number;
  rate_mpps: number;
  state: string;
}

interface KeldyshBufSnapshot {
  module: string;
  version: string;
  buffer_id: string;
  contours_buffered: number;
  action_anomalies: number;
  last_contour_id: number;
  last_action_fj: number;
  last_rate_mpps: number;
  contours: KeldyshContourEntry[];
}

interface SynthBundleEntry {
  bundle_id: string;
  epoch: number;
  nilpotent_order: number;
  proof_hex: string;
}

interface SyntheticDiffSnapshot {
  module: string;
  version: string;
  prover_id: string;
  bundles_proved: number;
  tangent_faults: number;
  last_epoch: number;
  last_bundle_id: string;
  last_proof_hex: string;
  bundles: SynthBundleEntry[];
}

interface TelemetryPoint {
  ts: string;
  requests: number;
  bytesTotal: number;
  latencyMs: number;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function formatDuration(sec: number): string {
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  if (h > 0) return `${h}h ${m}m ${s}s`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

// Session-only Basic Auth override for port 8899 (strictly held in JS memory; never written to browser storage)
let inMemoryEngineBasicAuth: string | null = null;

async function queryCEngine<T>(
  reqPath: string,
): Promise<{ data: T | null; latencyMs: number; unauthorized?: boolean; cAuthRequired?: boolean; rateLimited?: boolean }> {
  const headers: Record<string, string> = {};
  if (inMemoryEngineBasicAuth) {
    headers.Authorization = inMemoryEngineBasicAuth;
  }
  const res = await studioFetch('/api/c-server/request', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ method: 'GET', path: reqPath, headers, useServerAuth: true }),
  });
  if (res.status === 401) return { data: null, latencyMs: 0, unauthorized: true };
  if (!res.ok) return { data: null, latencyMs: 0 };
  const payload = await res.json();
  if (payload?.statusCode === 401) return { data: null, latencyMs: 0, cAuthRequired: true };
  if (payload?.statusCode === 429) return { data: null, latencyMs: 0, rateLimited: true };
  if (!payload || typeof payload.body !== 'string') return { data: null, latencyMs: 0 };
  try {
    return {
      data: JSON.parse(payload.body) as T,
      latencyMs: typeof payload.latencyMs === 'number' ? payload.latencyMs : 0,
    };
  } catch {
    return { data: null, latencyMs: 0 };
  }
}

async function runPacedQueries(tasks: Array<() => Promise<void>>, chunkSize = 10, pauseMs = 320): Promise<void> {
  for (let i = 0; i < tasks.length; i += chunkSize) {
    await Promise.all(tasks.slice(i, i + chunkSize).map((fn) => fn()));
    if (i + chunkSize < tasks.length) {
      await new Promise((r) => setTimeout(r, pauseMs));
    }
  }
}

export const TelemetryDashboard: React.FC = () => {
  const [metrics, setMetrics] = useState<MetricsSnapshot | null>(null);
  const [selfHeal, setSelfHeal] = useState<SelfHealSnapshot | null>(null);
  const [sandbox, setSandbox] = useState<SandboxSnapshot | null>(null);
  const [proxyPool, setProxyPool] = useState<ProxyPoolSnapshot | null>(null);
  const [mtls, setMtls] = useState<MtlsSnapshot | null>(null);
  const [sslStatus, setSslStatus] = useState<SslStatusSnapshot | null>(null);
  const [cloudMesh, setCloudMesh] = useState<CloudMeshSnapshot | null>(null);
  const [ioUring, setIoUring] = useState<IoUringSnapshot | null>(null);
  const [xds, setXds] = useState<XdsSnapshot | null>(null);
  const [profiler, setProfiler] = useState<ProfilerSnapshot | null>(null);
  const [dpu, setDpu] = useState<DpuSnapshot | null>(null);
  const [zk, setZk] = useState<ZkSnapshot | null>(null);
  const [rdma, setRdma] = useState<RdmaSnapshot | null>(null);
  const [cpo, setCpo] = useState<CpoSnapshot | null>(null);
  const [bbr, setBbr] = useState<BbrSnapshot | null>(null);
  const [formal, setFormal] = useState<FormalSnapshot | null>(null);
  const [afxdp, setAfxdp] = useState<AfxdpSnapshot | null>(null);
  const [federation, setFederation] = useState<FederationSnapshot | null>(null);
  const [replay, setReplay] = useState<ReplaySnapshot | null>(null);
  const [enclave, setEnclave] = useState<EnclaveSnapshot | null>(null);
  const [neuro, setNeuro] = useState<NeuroSnapshot | null>(null);
  const [keyvault, setKeyvault] = useState<KeyvaultSnapshot | null>(null);
  const [gpuTee, setGpuTee] = useState<GpuTeeSnapshot | null>(null);
  const [mldsa, setMldsa] = useState<MldsaSnapshot | null>(null);
  const [rdmaSnap, setRdmaSnap] = useState<RdmaSnapSnapshot | null>(null);
  const [cxlFabric, setCxlFabric] = useState<CxlFabricSnapshot | null>(null);
  const [orbitalMesh, setOrbitalMesh] = useState<OrbitalMeshSnapshot | null>(null);
  const [mpcTelemetry, setMpcTelemetry] = useState<MpcTelemetrySnapshot | null>(null);
  const [cxlRdma, setCxlRdma] = useState<CxlRdmaSnapshot | null>(null);
  const [orbitalQkd, setOrbitalQkd] = useState<OrbitalQkdSnapshot | null>(null);
  const [policySynth, setPolicySynth] = useState<PolicySynthSnapshot | null>(null);
  const [photonicAllReduce, setPhotonicAllReduce] = useState<PhotonicAllReduceSnapshot | null>(null);
  const [teeLedger, setTeeLedger] = useState<TeeLedgerSnapshot | null>(null);
  const [chaosGovernor, setChaosGovernor] = useState<ChaosGovernorSnapshot | null>(null);
  const [photonicHv, setPhotonicHv] = useState<PhotonicHvSnapshot | null>(null);
  const [thresholdBft, setThresholdBft] = useState<ThresholdBftSnapshot | null>(null);
  const [carbonSla, setCarbonSla] = useState<CarbonSlaSnapshot | null>(null);
  const [zkOptical, setZkOptical] = useState<ZkOpticalSnapshot | null>(null);
  const [sovereignMigrate, setSovereignMigrate] = useState<SovereignMigrateSnapshot | null>(null);
  const [thermalGuard, setThermalGuard] = useState<ThermalGuardSnapshot | null>(null);
  const [qRepeater, setQRepeater] = useState<QRepeaterSnapshot | null>(null);
  const [photonicSched, setPhotonicSched] = useState<PhotonicSchedSnapshot | null>(null);
  const [verifiableAi, setVerifiableAi] = useState<VerifiableAiSnapshot | null>(null);
  const [orbitalCluster, setOrbitalCluster] = useState<OrbitalClusterSnapshot | null>(null);
  const [microcodeEvolve, setMicrocodeEvolve] = useState<MicrocodeEvolveSnapshot | null>(null);
  const [bioQuorum, setBioQuorum] = useState<BioQuorumSnapshot | null>(null);
  const [agiFabric, setAgiFabric] = useState<AgiFabricSnapshot | null>(null);
  const [siliconHeal, setSiliconHeal] = useState<SiliconHealSnapshot | null>(null);
  const [zkInvariance, setZkInvariance] = useState<ZkInvarianceSnapshot | null>(null);
  const [cryoSwitch, setCryoSwitch] = useState<CryoSwitchSnapshot | null>(null);
  const [lagrangeRelay, setLagrangeRelay] = useState<LagrangeRelaySnapshot | null>(null);
  const [cheriMte, setCheriMte] = useState<CheriMteSnapshot | null>(null);
  const [swarmBeam, setSwarmBeam] = useState<SwarmBeamSnapshot | null>(null);
  const [neutrinoLedger, setNeutrinoLedger] = useState<NeutrinoLedgerSnapshot | null>(null);
  const [rtlEquiv, setRtlEquiv] = useState<RtlEquivSnapshot | null>(null);
  const [oortLens, setOortLens] = useState<OortLensSnapshot | null>(null);
  const [adiabaticGate, setAdiabaticGate] = useState<AdiabaticGateSnapshot | null>(null);
  const [microHv, setMicroHv] = useState<MicroHvSynthSnapshot | null>(null);
  const [pulsarClock, setPulsarClock] = useState<PulsarClockSnapshot | null>(null);
  const [vacuumTdm, setVacuumTdm] = useState<VacuumTdmSnapshot | null>(null);
  const [causalCone, setCausalCone] = useState<CausalConeSnapshot | null>(null);
  const [anyonBraid, setAnyonBraid] = useState<AnyonBraidSnapshot | null>(null);
  const [holoMirror, setHoloMirror] = useState<HolographicMirrorSnapshot | null>(null);
  const [leanProver, setLeanProver] = useState<LeanProverSnapshot | null>(null);
  const [floquetQec, setFloquetQec] = useState<FloquetQecSnapshot | null>(null);
  const [kramersShaper, setKramersShaper] = useState<KramersShaperSnapshot | null>(null);
  const [hottKernel, setHottKernel] = useState<HottKernelSnapshot | null>(null);
  const [yangMills, setYangMills] = useState<YangMillsSnapshot | null>(null);
  const [casimirSwitch, setCasimirSwitch] = useState<CasimirSwitchSnapshot | null>(null);
  const [toposLedger, setToposLedger] = useState<ToposLedgerSnapshot | null>(null);
  const [stringNet, setStringNet] = useState<StringNetSnapshot | null>(null);
  const [bekensteinBuf, setBekensteinBuf] = useState<BekensteinBufSnapshot | null>(null);
  const [omegaProver, setOmegaProver] = useState<OmegaProverSnapshot | null>(null);
  const [meraRouter, setMeraRouter] = useState<MeraRouterSnapshot | null>(null);
  const [schwingerAmp, setSchwingerAmp] = useState<SchwingerAmpSnapshot | null>(null);
  const [martinLofKernel, setMartinLofKernel] = useState<MartinLofKernelSnapshot | null>(null);
  const [tqftCobordism, setTqftCobordism] = useState<TqftCobordismSnapshot | null>(null);
  const [symplecticNoether, setSymplecticNoether] = useState<SymplecticNoetherSnapshot | null>(null);
  const [cubicalModal, setCubicalModal] = useState<CubicalModalSnapshot | null>(null);
  const [segalSpace, setSegalSpace] = useState<SegalSpaceSnapshot | null>(null);
  const [landauerBuf, setLandauerBuf] = useState<LandauerBufSnapshot | null>(null);
  const [bisimGuard, setBisimGuard] = useState<BisimGuardSnapshot | null>(null);
  const [operadRouter, setOperadRouter] = useState<OperadRouterSnapshot | null>(null);
  const [hawkingPage, setHawkingPage] = useState<HawkingPageSnapshot | null>(null);
  const [directedUniv, setDirectedUniv] = useState<DirectedUnivSnapshot | null>(null);
  const [derivedStack, setDerivedStack] = useState<DerivedStackSnapshot | null>(null);
  const [keldyshBuf, setKeldyshBuf] = useState<KeldyshBufSnapshot | null>(null);
  const [syntheticDiff, setSyntheticDiff] = useState<SyntheticDiffSnapshot | null>(null);
  const [history, setHistory] = useState<TelemetryPoint[]>([]);
  const [autoRefresh, setAutoRefresh] = useState<boolean>(true);
  const [isRefreshing, setIsRefreshing] = useState<boolean>(false);
  const [actionBanner, setActionBanner] = useState<string | null>(null);
  const [cAuthRequired, setCAuthRequired] = useState<boolean>(false);
  const [cAuthUserInput, setCAuthUserInput] = useState<string>('');
  const [cAuthPassInput, setCAuthPassInput] = useState<string>('');
  const [isActionRunning, setIsActionRunning] = useState<boolean>(false);
  const [lastUpdated, setLastUpdated] = useState<string>('--:--:--');

  const fetchAllTelemetry = useCallback(async (includeExtendedModules = true) => {
    setIsRefreshing(true);
    try {
      const [mRes, shRes, sbRes, ppRes, mtRes, sslRes, cmRes] = await Promise.all([
        queryCEngine<MetricsSnapshot>('/metrics-json'),
        queryCEngine<SelfHealSnapshot>('/self-heal-status?json=1'),
        queryCEngine<SandboxSnapshot>('/sandbox-status?json=1'),
        queryCEngine<ProxyPoolSnapshot>('/proxy-pool-status?json=1'),
        queryCEngine<MtlsSnapshot>('/mtls-status?json=1'),
        queryCEngine<SslStatusSnapshot>('/ssl-status?json=1'),
        queryCEngine<CloudMeshSnapshot>('/cloud-mesh-status'),
      ]);

      if (mRes.unauthorized) {
        setActionBanner('Studio control plane is locked. Click Unlock Studio in the header to view live engine telemetry.');
        return;
      }
      if (mRes.cAuthRequired) {
        setCAuthRequired(true);
        return;
      }
      setCAuthRequired(false);

      if (mRes.data) {
        setMetrics(mRes.data);
        const ts = new Date().toTimeString().slice(0, 8);
        setLastUpdated(ts);
        setHistory((prev) => {
          const next = [
            ...prev,
            {
              ts,
              requests: mRes.data!.requests_total,
              bytesTotal: mRes.data!.bytes_read_total + mRes.data!.bytes_written_total,
              latencyMs: mRes.latencyMs,
            },
          ];
          return next.slice(-24);
        });
      }
      if (shRes.data) setSelfHeal(shRes.data);
      if (sbRes.data) setSandbox(sbRes.data);
      if (ppRes.data) setProxyPool(ppRes.data);
      if (mtRes.data) setMtls(mtRes.data);
      if (sslRes.data) setSslStatus(sslRes.data);
      if (cmRes.data) setCloudMesh(cmRes.data);

      if (!includeExtendedModules) return;

      await runPacedQueries([
        async () => { const r = await queryCEngine<IoUringSnapshot>('/uring-status?json=1'); if (r.data) setIoUring(r.data); },
        async () => { const r = await queryCEngine<XdsSnapshot>('/xds-status?json=1'); if (r.data) setXds(r.data); },
        async () => { const r = await queryCEngine<ProfilerSnapshot>('/profiler-status?json=1'); if (r.data) setProfiler(r.data); },
        async () => { const r = await queryCEngine<DpuSnapshot>('/dpu-status?json=1'); if (r.data) setDpu(r.data); },
        async () => { const r = await queryCEngine<ZkSnapshot>('/zk-status?json=1'); if (r.data) setZk(r.data); },
        async () => { const r = await queryCEngine<RdmaSnapshot>('/rdma-status?json=1'); if (r.data) setRdma(r.data); },
        async () => { const r = await queryCEngine<CpoSnapshot>('/cpo-status?json=1'); if (r.data) setCpo(r.data); },
        async () => { const r = await queryCEngine<BbrSnapshot>('/bbr-status?json=1'); if (r.data) setBbr(r.data); },
        async () => { const r = await queryCEngine<FormalSnapshot>('/formal-status?json=1'); if (r.data) setFormal(r.data); },
        async () => { const r = await queryCEngine<AfxdpSnapshot>('/afxdp-status?json=1'); if (r.data) setAfxdp(r.data); },
        async () => { const r = await queryCEngine<FederationSnapshot>('/federation-status?json=1'); if (r.data) setFederation(r.data); },
        async () => { const r = await queryCEngine<ReplaySnapshot>('/replay-status?json=1'); if (r.data) setReplay(r.data); },
        async () => { const r = await queryCEngine<EnclaveSnapshot>('/enclave-status?json=1'); if (r.data) setEnclave(r.data); },
        async () => { const r = await queryCEngine<NeuroSnapshot>('/neuro-status?json=1'); if (r.data) setNeuro(r.data); },
        async () => { const r = await queryCEngine<KeyvaultSnapshot>('/keyvault-status?json=1'); if (r.data) setKeyvault(r.data); },
        async () => { const r = await queryCEngine<GpuTeeSnapshot>('/gpu-tee-status?json=1'); if (r.data) setGpuTee(r.data); },
        async () => { const r = await queryCEngine<MldsaSnapshot>('/mldsa-status?json=1'); if (r.data) setMldsa(r.data); },
        async () => { const r = await queryCEngine<RdmaSnapSnapshot>('/rdma-snap-status?json=1'); if (r.data) setRdmaSnap(r.data); },
        async () => { const r = await queryCEngine<CxlFabricSnapshot>('/cxl-status?json=1'); if (r.data) setCxlFabric(r.data); },
        async () => { const r = await queryCEngine<OrbitalMeshSnapshot>('/orbital-status?json=1'); if (r.data) setOrbitalMesh(r.data); },
        async () => { const r = await queryCEngine<MpcTelemetrySnapshot>('/mpc-status?json=1'); if (r.data) setMpcTelemetry(r.data); },
        async () => { const r = await queryCEngine<CxlRdmaSnapshot>('/cxl-rdma-status?json=1'); if (r.data) setCxlRdma(r.data); },
        async () => { const r = await queryCEngine<OrbitalQkdSnapshot>('/orbital-qkd-status?json=1'); if (r.data) setOrbitalQkd(r.data); },
        async () => { const r = await queryCEngine<PolicySynthSnapshot>('/policy-synth-status?json=1'); if (r.data) setPolicySynth(r.data); },
        async () => { const r = await queryCEngine<PhotonicAllReduceSnapshot>('/photonic-allreduce-status?json=1'); if (r.data) setPhotonicAllReduce(r.data); },
        async () => { const r = await queryCEngine<TeeLedgerSnapshot>('/tee-ledger-status?json=1'); if (r.data) setTeeLedger(r.data); },
        async () => { const r = await queryCEngine<ChaosGovernorSnapshot>('/chaos-governor-status?json=1'); if (r.data) setChaosGovernor(r.data); },
        async () => { const r = await queryCEngine<PhotonicHvSnapshot>('/photonic-hv-status?json=1'); if (r.data) setPhotonicHv(r.data); },
        async () => { const r = await queryCEngine<ThresholdBftSnapshot>('/threshold-bft-status?json=1'); if (r.data) setThresholdBft(r.data); },
        async () => { const r = await queryCEngine<CarbonSlaSnapshot>('/carbon-sla-status?json=1'); if (r.data) setCarbonSla(r.data); },
        async () => { const r = await queryCEngine<ZkOpticalSnapshot>('/zk-optical-status?json=1'); if (r.data) setZkOptical(r.data); },
        async () => { const r = await queryCEngine<SovereignMigrateSnapshot>('/sovereign-migrate-status?json=1'); if (r.data) setSovereignMigrate(r.data); },
        async () => { const r = await queryCEngine<ThermalGuardSnapshot>('/thermal-guard-status?json=1'); if (r.data) setThermalGuard(r.data); },
        async () => { const r = await queryCEngine<QRepeaterSnapshot>('/qrepeater-status?json=1'); if (r.data) setQRepeater(r.data); },
        async () => { const r = await queryCEngine<PhotonicSchedSnapshot>('/photonic-sched-status?json=1'); if (r.data) setPhotonicSched(r.data); },
        async () => { const r = await queryCEngine<VerifiableAiSnapshot>('/verifiable-ai-status?json=1'); if (r.data) setVerifiableAi(r.data); },
        async () => { const r = await queryCEngine<OrbitalClusterSnapshot>('/orbital-cluster-status?json=1'); if (r.data) setOrbitalCluster(r.data); },
        async () => { const r = await queryCEngine<MicrocodeEvolveSnapshot>('/microcode-evolve-status?json=1'); if (r.data) setMicrocodeEvolve(r.data); },
        async () => { const r = await queryCEngine<BioQuorumSnapshot>('/bio-quorum-status?json=1'); if (r.data) setBioQuorum(r.data); },
        async () => { const r = await queryCEngine<AgiFabricSnapshot>('/agi-fabric-status?json=1'); if (r.data) setAgiFabric(r.data); },
        async () => { const r = await queryCEngine<SiliconHealSnapshot>('/silicon-heal-status?json=1'); if (r.data) setSiliconHeal(r.data); },
        async () => { const r = await queryCEngine<ZkInvarianceSnapshot>('/zk-invariance-status?json=1'); if (r.data) setZkInvariance(r.data); },
        async () => { const r = await queryCEngine<CryoSwitchSnapshot>('/cryo-switch-status?json=1'); if (r.data) setCryoSwitch(r.data); },
        async () => { const r = await queryCEngine<LagrangeRelaySnapshot>('/lagrange-relay-status?json=1'); if (r.data) setLagrangeRelay(r.data); },
        async () => { const r = await queryCEngine<CheriMteSnapshot>('/cheri-mte-status?json=1'); if (r.data) setCheriMte(r.data); },
        async () => { const r = await queryCEngine<SwarmBeamSnapshot>('/swarm-beam-status?json=1'); if (r.data) setSwarmBeam(r.data); },
        async () => { const r = await queryCEngine<NeutrinoLedgerSnapshot>('/neutrino-ledger-status?json=1'); if (r.data) setNeutrinoLedger(r.data); },
        async () => { const r = await queryCEngine<RtlEquivSnapshot>('/rtl-equiv-status?json=1'); if (r.data) setRtlEquiv(r.data); },
        async () => { const r = await queryCEngine<OortLensSnapshot>('/oort-lens-status?json=1'); if (r.data) setOortLens(r.data); },
        async () => { const r = await queryCEngine<AdiabaticGateSnapshot>('/adiabatic-gate-status?json=1'); if (r.data) setAdiabaticGate(r.data); },
        async () => { const r = await queryCEngine<MicroHvSynthSnapshot>('/micro-hv-status?json=1'); if (r.data) setMicroHv(r.data); },
        async () => { const r = await queryCEngine<PulsarClockSnapshot>('/pulsar-clock-status?json=1'); if (r.data) setPulsarClock(r.data); },
        async () => { const r = await queryCEngine<VacuumTdmSnapshot>('/vacuum-tdm-status?json=1'); if (r.data) setVacuumTdm(r.data); },
        async () => { const r = await queryCEngine<CausalConeSnapshot>('/causal-cone-status?json=1'); if (r.data) setCausalCone(r.data); },
        async () => { const r = await queryCEngine<AnyonBraidSnapshot>('/anyon-braid-status?json=1'); if (r.data) setAnyonBraid(r.data); },
        async () => { const r = await queryCEngine<HolographicMirrorSnapshot>('/holographic-mirror-status?json=1'); if (r.data) setHoloMirror(r.data); },
        async () => { const r = await queryCEngine<LeanProverSnapshot>('/lean-prover-status?json=1'); if (r.data) setLeanProver(r.data); },
        async () => { const r = await queryCEngine<FloquetQecSnapshot>('/floquet-qec-status?json=1'); if (r.data) setFloquetQec(r.data); },
        async () => { const r = await queryCEngine<KramersShaperSnapshot>('/kramers-shaper-status?json=1'); if (r.data) setKramersShaper(r.data); },
        async () => { const r = await queryCEngine<HottKernelSnapshot>('/hott-kernel-status?json=1'); if (r.data) setHottKernel(r.data); },
        async () => { const r = await queryCEngine<YangMillsSnapshot>('/yang-mills-status?json=1'); if (r.data) setYangMills(r.data); },
        async () => { const r = await queryCEngine<CasimirSwitchSnapshot>('/casimir-switch-status?json=1'); if (r.data) setCasimirSwitch(r.data); },
        async () => { const r = await queryCEngine<ToposLedgerSnapshot>('/topos-ledger-status?json=1'); if (r.data) setToposLedger(r.data); },
        async () => { const r = await queryCEngine<StringNetSnapshot>('/string-net-status?json=1'); if (r.data) setStringNet(r.data); },
        async () => { const r = await queryCEngine<BekensteinBufSnapshot>('/bekenstein-buf-status?json=1'); if (r.data) setBekensteinBuf(r.data); },
        async () => { const r = await queryCEngine<OmegaProverSnapshot>('/omega-prover-status?json=1'); if (r.data) setOmegaProver(r.data); },
        async () => { const r = await queryCEngine<MeraRouterSnapshot>('/mera-router-status?json=1'); if (r.data) setMeraRouter(r.data); },
        async () => { const r = await queryCEngine<SchwingerAmpSnapshot>('/schwinger-amp-status?json=1'); if (r.data) setSchwingerAmp(r.data); },
        async () => { const r = await queryCEngine<MartinLofKernelSnapshot>('/martinlof-kernel-status?json=1'); if (r.data) setMartinLofKernel(r.data); },
        async () => { const r = await queryCEngine<TqftCobordismSnapshot>('/tqft-cobordism-status?json=1'); if (r.data) setTqftCobordism(r.data); },
        async () => { const r = await queryCEngine<SymplecticNoetherSnapshot>('/symplectic-noether-status?json=1'); if (r.data) setSymplecticNoether(r.data); },
        async () => { const r = await queryCEngine<CubicalModalSnapshot>('/cubical-modal-status?json=1'); if (r.data) setCubicalModal(r.data); },
        async () => { const r = await queryCEngine<SegalSpaceSnapshot>('/segal-space-status?json=1'); if (r.data) setSegalSpace(r.data); },
        async () => { const r = await queryCEngine<LandauerBufSnapshot>('/landauer-buf-status?json=1'); if (r.data) setLandauerBuf(r.data); },
        async () => { const r = await queryCEngine<BisimGuardSnapshot>('/bisim-guard-status?json=1'); if (r.data) setBisimGuard(r.data); },
        async () => { const r = await queryCEngine<OperadRouterSnapshot>('/operad-router-status?json=1'); if (r.data) setOperadRouter(r.data); },
        async () => { const r = await queryCEngine<HawkingPageSnapshot>('/hawking-page-status?json=1'); if (r.data) setHawkingPage(r.data); },
        async () => { const r = await queryCEngine<DirectedUnivSnapshot>('/directed-univ-status?json=1'); if (r.data) setDirectedUniv(r.data); },
        async () => { const r = await queryCEngine<DerivedStackSnapshot>('/derived-stack-status?json=1'); if (r.data) setDerivedStack(r.data); },
        async () => { const r = await queryCEngine<KeldyshBufSnapshot>('/keldysh-buf-status?json=1'); if (r.data) setKeldyshBuf(r.data); },
        async () => { const r = await queryCEngine<SyntheticDiffSnapshot>('/synthetic-diff-status?json=1'); if (r.data) setSyntheticDiff(r.data); },
      ], 10, 320);
    } catch {
      // Transient C engine restart or polling hiccup
    } finally {
      setIsRefreshing(false);
    }
  }, []);

  useEffect(() => {
    fetchAllTelemetry(true);
    if (!autoRefresh) return;
    const timer = setInterval(() => fetchAllTelemetry(false), 2000);
    return () => clearInterval(timer);
  }, [autoRefresh, fetchAllTelemetry]);

  const handleApplyEngineBasicAuth = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!cAuthUserInput.trim() || !cAuthPassInput) return;
    inMemoryEngineBasicAuth = `Basic ${btoa(`${cAuthUserInput.trim()}:${cAuthPassInput}`)}`;
    setCAuthPassInput('');
    await fetchAllTelemetry(true);
  };

  const handleHotReload = async () => {
    setIsActionRunning(true);
    setActionBanner(null);
    try {
      const res = await queryCEngine<{ status: string; config_reloads_total: number; active_connections_preserved: number }>('/self-heal/reload');
      if (res.unauthorized) {
        openStudioAuthModal('Unlock the Studio control plane to execute engine actions.');
        return;
      }
      if (res.data) {
        setActionBanner(
          `Zero-Downtime Hot Reload complete (${res.data.status}) · Reload #${res.data.config_reloads_total} · Preserved ${res.data.active_connections_preserved} active connections`
        );
      }
      await fetchAllTelemetry();
    } finally {
      setIsActionRunning(false);
    }
  };

  const handleTriggerSpliceAndMtls = async () => {
    setIsActionRunning(true);
    setActionBanner(null);
    try {
      const [spliceRes, mtlsRes] = await Promise.all([
        queryCEngine<{ status: string; acquired_slot_id: number; backend: string }>('/proxy-pool/acquire?backend=127.0.0.1:3000'),
        queryCEngine<{ status: string; spiffe_id: string; x509_sha256_fingerprint: string }>('/mtls/verify?spiffe_id=spiffe://she.mesh/ns/prod/sa/api-gateway'),
      ]);
      if (spliceRes.data && mtlsRes.data) {
        setActionBanner(
          `eBPF SOCKMAP spliced slot #${spliceRes.data.acquired_slot_id} -> ${spliceRes.data.backend} · OpenSSL mTLS verified ${mtlsRes.data.spiffe_id}`
        );
      }
      await fetchAllTelemetry();
    } finally {
      setIsActionRunning(false);
    }
  };

  const handleSyncXdsAndProfile = async () => {
    setIsActionRunning(true);
    setActionBanner(null);
    try {
      const [xdsSyncRes, uringRes, profRes] = await Promise.all([
        queryCEngine<{ snapshot_version: number; nonce: string }>('/xds/sync?control_plane=xds://global.she.mesh:18000'),
        queryCEngine<{ cqe_sequence: number; bytes_submitted: number }>('/uring/submit?bytes=65536&offset=0'),
        queryCEngine<{ samples_captured: number; alertmanager_state: string }>('/profiler/capture?ms=100'),
      ]);
      if (xdsSyncRes.data && uringRes.data && profRes.data) {
        setActionBanner(
          `Delta-xDS synced v${xdsSyncRes.data.snapshot_version} (${xdsSyncRes.data.nonce}) · io_uring CQE #${uringRes.data.cqe_sequence} · Profiler +${profRes.data.samples_captured} samples (${profRes.data.alertmanager_state})`
        );
      }
      await fetchAllTelemetry();
    } finally {
      setIsActionRunning(false);
    }
  };

  const handleRunDpuZkRdma = async () => {
    setIsActionRunning(true);
    setActionBanner(null);
    try {
      const [dpuRes, zkRes, rdmaRes] = await Promise.all([
        queryCEngine<{ nic_flow_id: number; total_flows_offloaded: number }>('/dpu/offload?flow_id=1024&policy=strict-waf'),
        queryCEngine<{ zk_commitment_sha256: string; verify_time_us: number }>('/zk/prove?claim=eu-gdpr-sovereign-tenant'),
        queryCEngine<{ qp_num: number; dma_bytes_posted: number }>('/rdma/post-send?qp=201&bytes=1048576'),
      ]);
      if (dpuRes.data && zkRes.data && rdmaRes.data) {
        setActionBanner(
          `DOCA Flow #${dpuRes.data.nic_flow_id} offloaded · Groth16 ZK proved (${zkRes.data.verify_time_us}us) · RDMA QP#${rdmaRes.data.qp_num} DMA +${formatBytes(rdmaRes.data.dma_bytes_posted)}`
        );
      }
      await fetchAllTelemetry();
    } finally {
      setIsActionRunning(false);
    }
  };

  const handleRunCpoBbrFormal = async () => {
    setIsActionRunning(true);
    setActionBanner(null);
    try {
      const [cpoRes, bbrRes, fmRes] = await Promise.all([
        queryCEngine<{ lane_id: number; aggregate_gbps: number; target_power_dbm: number }>('/cpo/tune?lane=1&power=-2'),
        queryCEngine<{ flow_id: number; phase: string; pacing_rate_bps: number }>('/bbr/pace?flow=101&rtt_us=180&bw_mbps=40000'),
        queryCEngine<{ status: string; rules_verified: number; violations_detected: number }>('/formal/verify'),
      ]);
      if (cpoRes.data && bbrRes.data && fmRes.data) {
        setActionBanner(
          `CPO Lane #${cpoRes.data.lane_id} tuned (${cpoRes.data.aggregate_gbps} Gbps) · BBRv3 ${bbrRes.data.phase} (${(bbrRes.data.pacing_rate_bps / 1e9).toFixed(1)} Gbps) · Formal FSM ${fmRes.data.status} (${fmRes.data.rules_verified} rules, ${fmRes.data.violations_detected} violations)`
        );
      }
      await fetchAllTelemetry();
    } finally {
      setIsActionRunning(false);
    }
  };

  const handleRunAfxdpFedReplay = async () => {
    setIsActionRunning(true);
    setActionBanner(null);
    try {
      const [afxRes, fedRes, repRes] = await Promise.all([
        queryCEngine<{ ifname: string; queue_id: number; umem_frames: number }>('/afxdp/bind?ifname=eth0&queue=0'),
        queryCEngine<{ cluster_id: string; global_epoch: number }>('/federation/sync?cluster=eu-west-mesh&policy=zero-trust-strict'),
        queryCEngine<{ seq_verified: number; deterministic_hash: string }>('/replay/verify'),
      ]);
      if (afxRes.data && fedRes.data && repRes.data) {
        setActionBanner(
          `AF_XDP ${afxRes.data.ifname}:Q${afxRes.data.queue_id} (${afxRes.data.umem_frames} UMEM frames) · Federation ${fedRes.data.cluster_id} Epoch #${fedRes.data.global_epoch} · Replay #${repRes.data.seq_verified} (${repRes.data.deterministic_hash})`
        );
      }
      await fetchAllTelemetry();
    } finally {
      setIsActionRunning(false);
    }
  };

  const handleRunPhase19 = async () => {
    setIsActionRunning(true);
    setActionBanner(null);
    try {
      const [encRes, neuRes, kvRes] = await Promise.all([
        queryCEngine<{ tee_platform: string; measurement_sha256: string; quotes_verified: number }>('/enclave/attest?platform=AMD-SEV-SNP&nonce=prod-quote-01'),
        queryCEngine<{ flow_id: number; membrane_mv: number; verdict: string }>('/neuro/spike?flow=401&isi_us=120'),
        queryCEngine<{ sealed_key_id: string; rotation_epoch: number; tenant: string }>('/keyvault/seal?tenant=sovereign-ai&ttl=3600'),
      ]);
      if (encRes.data && neuRes.data && kvRes.data) {
        setActionBanner(
          `TEE ${encRes.data.tee_platform} attested (#${encRes.data.quotes_verified}) · Neuro Flow #${neuRes.data.flow_id} ${neuRes.data.verdict} (${neuRes.data.membrane_mv}mV) · KeyVault ${kvRes.data.sealed_key_id} Epoch #${kvRes.data.rotation_epoch}`
        );
      }
      await fetchAllTelemetry();
    } finally {
      setIsActionRunning(false);
    }
  };

  const handleRunPhase20 = async () => {
    setIsActionRunning(true);
    setActionBanner(null);
    try {
      const [gpuRes, mldRes, snapRes] = await Promise.all([
        queryCEngine<{ device_id: number; model_tag: string; contexts_attested: number }>('/gpu-tee/attest?device=0&model=llama4-405b-fp8'),
        queryCEngine<{ suite: string; signer: string; envelopes_verified: number }>('/mldsa/verify?signer=she-ctrl-primary&payload=route-epoch-20'),
        queryCEngine<{ snap_id: string; region: string; snapshots_committed: number }>('/rdma-snap/commit?region=us-west-2'),
      ]);
      if (gpuRes.data && mldRes.data && snapRes.data) {
        setActionBanner(
          `GPU#${gpuRes.data.device_id} ${gpuRes.data.model_tag} attested (#${gpuRes.data.contexts_attested}) · ${mldRes.data.suite} verified (#${mldRes.data.envelopes_verified}) · RDMA Snap ${snapRes.data.snap_id} -> ${snapRes.data.region}`
        );
      }
      await fetchAllTelemetry();
    } finally {
      setIsActionRunning(false);
    }
  };

  const handleRunPhase21 = async () => {
    setIsActionRunning(true);
    setActionBanner(null);
    try {
      const [cxlRes, orbRes, mpcRes] = await Promise.all([
        queryCEngine<{ pool_id: number; fabric_addr: string; access_ns: number; total_alloc_ops: number }>('/cxl/alloc?pool=0&bytes=2097152'),
        queryCEngine<{ sat_id: string; snr_db: number; wave_lock: string; doppler_resyncs: number }>('/orbital/route?sat=LEO-STAR-01&doppler_khz=420'),
        queryCEngine<{ cohort: string; cohort_sum: number; rounds_aggregated: number }>('/mpc/aggregate?cohort=eu-sovereign-ai&metric=12500'),
      ]);
      if (cxlRes.data && orbRes.data && mpcRes.data) {
        setActionBanner(
          `CXL Pool#${cxlRes.data.pool_id} @ ${cxlRes.data.fabric_addr} (${cxlRes.data.access_ns}ns) · OISL ${orbRes.data.sat_id} ${orbRes.data.wave_lock} (${orbRes.data.snr_db}dB) · MPC ${mpcRes.data.cohort} sum=${mpcRes.data.cohort_sum.toLocaleString()}`
        );
      }
      await fetchAllTelemetry();
    } finally {
      setIsActionRunning(false);
    }
  };

  const handleRunPhase22 = async () => {
    setIsActionRunning(true);
    setActionBanner(null);
    try {
      const [crRes, oqRes, psRes] = await Promise.all([
        queryCEngine<{ rdma_rkey: string; remote_rack: number; rtt_ns: number }>('/cxl-rdma/bridge?pool=0&rack=2&bytes=4194304'),
        queryCEngine<{ sat_id: string; ground_station: string; qber_bps: number }>('/orbital-qkd/handoff?sat=LEO-STAR-01&ground=GND-ZURICH-01'),
        queryCEngine<{ intent: string; ebpf_insns: number; policies_synthesized: number }>('/policy-synth/compile?intent=isolate-tenant-kv-cache'),
      ]);
      if (crRes.data && oqRes.data && psRes.data) {
        setActionBanner(
          `CXL-RDMA Rack#${crRes.data.remote_rack} ${crRes.data.rdma_rkey} (${crRes.data.rtt_ns}ns) · QKD ${oqRes.data.sat_id}->${oqRes.data.ground_station} (QBER ${(oqRes.data.qber_bps / 100).toFixed(2)}%) · eBPF Policy '${psRes.data.intent}' (${psRes.data.ebpf_insns} insns)`
        );
      }
      await fetchAllTelemetry();
    } finally {
      setIsActionRunning(false);
    }
  };

  const handleRunPhase23 = async () => {
    setIsActionRunning(true);
    setActionBanner(null);
    try {
      const [paRes, tlRes, cgRes] = await Promise.all([
        queryCEngine<{ ring_id: number; step_ns: number; total_steps: number }>('/photonic-allreduce/step?ring=0&bytes=16777216'),
        queryCEngine<{ seq: number; actor: string; merkle_root: string }>('/tee-ledger/append?actor=she-sev-snp-eu01&digest=policy-epoch-23'),
        queryCEngine<{ fault_type: string; recovery_us: number; verdict: string }>('/chaos-governor/inject?fault=packet-jitter&pct=15'),
      ]);
      if (paRes.data && tlRes.data && cgRes.data) {
        setActionBanner(
          `Photonic Ring#${paRes.data.ring_id} AllReduce (${paRes.data.step_ns}ns) · TEE Ledger #${tlRes.data.seq} (${tlRes.data.merkle_root.slice(0, 12)}…) · Chaos '${cgRes.data.fault_type}' ${cgRes.data.verdict} (${cgRes.data.recovery_us}us)`
        );
      }
      await fetchAllTelemetry();
    } finally {
      setIsActionRunning(false);
    }
  };

  const handleRunPhase24 = async () => {
    setIsActionRunning(true);
    setActionBanner(null);
    try {
      const [hvRes, bftRes, csRes] = await Promise.all([
        queryCEngine<{ tenant_id: number; pages_sliced: number; vfabric_id: string }>('/photonic-hv/slice?tenant=1&pages=4096'),
        queryCEngine<{ epoch_id: string; quorum: number; threshold_sig_hex: string }>('/threshold-bft/seal?epoch=epoch-24-leo&quorum=5'),
        queryCEngine<{ region: string; gco2_kwh: number; sla_tier: string }>('/carbon-sla/route?region=nordic-hydro&mw=350'),
      ]);
      if (hvRes.data && bftRes.data && csRes.data) {
        setActionBanner(
          `Photonic HV Tenant#${hvRes.data.tenant_id} (${hvRes.data.vfabric_id}) · Threshold BFT ${bftRes.data.epoch_id} Q=${bftRes.data.quorum} (${bftRes.data.threshold_sig_hex.slice(0, 12)}…) · Carbon SLA ${csRes.data.region} ${csRes.data.sla_tier} (${csRes.data.gco2_kwh}gCO2/kWh)`
        );
      }
      await fetchAllTelemetry();
    } finally {
      setIsActionRunning(false);
    }
  };

  const handleRunPhase25 = async () => {
    setIsActionRunning(true);
    setActionBanner(null);
    try {
      const [zkoRes, smRes, tgRes] = await Promise.all([
        queryCEngine<{ lambda_id: number; policy_tag: string; zk_proof_hex: string }>('/zk-optical/route?lambda=1&policy=sovereign-eu'),
        queryCEngine<{ src_enclave: string; dst_enclave: string; migration_us: number }>('/sovereign-migrate/move?src=eu-frankfurt-snp&dst=ch-zurich-tdx'),
        queryCEngine<{ rack_id: number; temp_mc: number; action: string }>('/thermal-guard/check?rack=1&temp_c=64&watts=8200'),
      ]);
      if (zkoRes.data && smRes.data && tgRes.data) {
        setActionBanner(
          `ZK Optical λ#${zkoRes.data.lambda_id} '${zkoRes.data.policy_tag}' (${zkoRes.data.zk_proof_hex.slice(0, 12)}…) · Sovereign Migrate ${smRes.data.src_enclave}->${smRes.data.dst_enclave} (${smRes.data.migration_us}us) · Thermal Rack#${tgRes.data.rack_id} ${(tgRes.data.temp_mc / 1000).toFixed(1)}C ${tgRes.data.action}`
        );
      }
      await fetchAllTelemetry();
    } finally {
      setIsActionRunning(false);
    }
  };

  const handleRunPhase26 = async () => {
    setIsActionRunning(true);
    setActionBanner(null);
    try {
      const [qrRes, pschRes, vaiRes] = await Promise.all([
        queryCEngine<{ hop_a: string; hop_b: string; fidelity_bps: number }>('/qrepeater/swap?hop_a=leo-relay-01&hop_b=lunar-l1-hub'),
        queryCEngine<{ slot_ns: number; workload_id: number; jitter_ps: number }>('/photonic-sched/tick?slot_ns=250&workload=4096'),
        queryCEngine<{ model_id: string; receipt_hex: string }>('/verifiable-ai/attest?model=llama4-405b-fp8&hash=a1b2c3d4e5f6'),
      ]);
      if (qrRes.data && pschRes.data && vaiRes.data) {
        setActionBanner(
          `QRepeater ${qrRes.data.hop_a}<->${qrRes.data.hop_b} (${(qrRes.data.fidelity_bps / 100).toFixed(2)}%) · Photonic OS ${pschRes.data.slot_ns}ns (${pschRes.data.jitter_ps}ps jitter) · AI Receipt ${vaiRes.data.model_id} (${vaiRes.data.receipt_hex.slice(0, 12)}…)`
        );
      }
      await fetchAllTelemetry();
    } finally {
      setIsActionRunning(false);
    }
  };

  const handleRunPhase27 = async () => {
    setIsActionRunning(true);
    setActionBanner(null);
    try {
      const [ocRes, mceRes, bqRes] = await Promise.all([
        queryCEngine<{ cluster_id: string; step_id: number; goodput_gbps: number }>('/orbital-cluster/sync?cluster=sun-sync-ai-01&step=8192'),
        queryCEngine<{ stage_name: string; target_ps: number; bitstream_hex: string }>('/microcode-evolve/synth?stage=xdp-pqc-parser&target_ps=420'),
        queryCEngine<{ op_id: string; signers: number; quorum_seal_hex: string }>('/bio-quorum/authorize?op=kernel-microcode-commit&signers=5'),
      ]);
      if (ocRes.data && mceRes.data && bqRes.data) {
        setActionBanner(
          `Orbital AI ${ocRes.data.cluster_id} step #${ocRes.data.step_id} (${ocRes.data.goodput_gbps} Gbps) · Silicon ${mceRes.data.stage_name} ${mceRes.data.target_ps}ps (${mceRes.data.bitstream_hex.slice(0, 12)}…) · Bio Quorum ${bqRes.data.op_id} S=${bqRes.data.signers} (${bqRes.data.quorum_seal_hex.slice(0, 12)}…)`
        );
      }
      await fetchAllTelemetry();
    } finally {
      setIsActionRunning(false);
    }
  };

  const handleRunPhase28 = async () => {
    setIsActionRunning(true);
    setActionBanner(null);
    try {
      const [afRes, shlRes, zkiRes] = await Promise.all([
        queryCEngine<{ region: string; tensor_id: number; route_hex: string }>('/agi-fabric/dispatch?region=eu-sovereign-core&tensor=90210'),
        queryCEngine<{ die_id: number; lane_idx: number; eye_margin_mv: number; skew_fs: number }>('/silicon-heal/recover?die=1&lane=12'),
        queryCEngine<{ invariant_id: string; epoch_id: number; proof_hex: string }>('/zk-invariance/prove?invariant=zero-cross-tenant-leak&epoch=2801'),
      ]);
      if (afRes.data && shlRes.data && zkiRes.data) {
        setActionBanner(
          `AGI Fabric ${afRes.data.region} T#${afRes.data.tensor_id} (${afRes.data.route_hex.slice(0, 12)}…) · Silicon Die#${shlRes.data.die_id} L${shlRes.data.lane_idx} ${shlRes.data.eye_margin_mv}mV/${shlRes.data.skew_fs}fs · ZK Invariance ${zkiRes.data.invariant_id} E#${zkiRes.data.epoch_id} (${zkiRes.data.proof_hex.slice(0, 12)}…)`
        );
      }
      await fetchAllTelemetry();
    } finally {
      setIsActionRunning(false);
    }
  };

  const handleRunPhase29 = async () => {
    setIsActionRunning(true);
    try {
      const [cryoRes, lagRes, cheriRes] = await Promise.all([
        queryCEngine<{ cryo_bank: number; kelvin_mk: number; bandwidth_gbps: number }>('/cryo-switch/route?bank=1&kelvin_mk=350'),
        queryCEngine<{ station_id: string; frame_id: number; seal_hex: string }>('/lagrange-relay/sync?station=l2-jwst-halo-01&frame=44096'),
        queryCEngine<{ region_tag: string; base_addr: number; len: number; cap_hex: string }>('/cheri-mte/seal?region=rx-ring-zero-copy&base=1048576&len=65536'),
      ]);
      if (cryoRes.data && lagRes.data && cheriRes.data) {
        setActionBanner(
          `Cryo Bank#${cryoRes.data.cryo_bank} ${cryoRes.data.kelvin_mk}mK (${cryoRes.data.bandwidth_gbps} Gbps) · Lagrange ${lagRes.data.station_id} F#${lagRes.data.frame_id} (${lagRes.data.seal_hex.slice(0, 12)}…) · CHERI/MTE ${cheriRes.data.region_tag} (${cheriRes.data.cap_hex.slice(0, 12)}…)`
        );
      }
      await fetchAllTelemetry();
    } finally {
      setIsActionRunning(false);
    }
  };

  const handleRunPhase30 = async () => {
    setIsActionRunning(true);
    try {
      const [swarmRes, neutRes, rtlRes] = await Promise.all([
        queryCEngine<{ node_id: string; au_millidist: number; bandwidth_bps: number }>('/swarm-beam/steer?node=swarm-l5-dyson-01&au_md=1200'),
        queryCEngine<{ shard_id: string; seq_id: number; hash_hex: string }>('/neutrino-ledger/commit?shard=tmr-core-01&seq=30001'),
        queryCEngine<{ unit_id: string; cycle_id: number; digest_hex: string }>('/rtl-equiv/verify?unit=alu-pqc-pipe-0&cycle=990400'),
      ]);
      if (swarmRes.data && neutRes.data && rtlRes.data) {
        setActionBanner(
          `Swarm ${swarmRes.data.node_id} (${(swarmRes.data.bandwidth_bps / 1e12).toFixed(1)} Tbps) · Neutrino ${neutRes.data.shard_id} S#${neutRes.data.seq_id} (${neutRes.data.hash_hex.slice(0, 12)}…) · RTL Equiv ${rtlRes.data.unit_id} C#${rtlRes.data.cycle_id} (${rtlRes.data.digest_hex.slice(0, 12)}…)`
        );
      }
      await fetchAllTelemetry();
    } finally {
      setIsActionRunning(false);
    }
  };

  const handleRunPhase31 = async () => {
    setIsActionRunning(true);
    try {
      const [oortRes, adiaRes, mhvRes] = await Promise.all([
        queryCEngine<{ beacon_id: string; arcsec_offset: number; snr_db: number }>('/oort-lens/align?beacon=sgl-focal-550au&arcsec=42'),
        queryCEngine<{ rail_id: number; pj_budget: number; ops_budget: number }>('/adiabatic-gate/budget?rail=1&pj=450'),
        queryCEngine<{ domain_id: string; lemma_id: number; proof_hex: string }>('/micro-hv/synth?domain=iommu-zero-copy-hv&lemma=31001'),
      ]);
      if (oortRes.data && adiaRes.data && mhvRes.data) {
        setActionBanner(
          `Oort ${oortRes.data.beacon_id} ${oortRes.data.arcsec_offset}" (${oortRes.data.snr_db} dB) · Adiabatic Rail#${adiaRes.data.rail_id} ${adiaRes.data.pj_budget}pJ (${(adiaRes.data.ops_budget / 1e9).toFixed(0)} Gops) · MicroHV ${mhvRes.data.domain_id} L#${mhvRes.data.lemma_id} (${mhvRes.data.proof_hex.slice(0, 12)}…)`
        );
      }
      await fetchAllTelemetry();
    } finally {
      setIsActionRunning(false);
    }
  };

  const handleRunPhase32 = async () => {
    setIsActionRunning(true);
    try {
      const [psrRes, vtdmRes, ccRes] = await Promise.all([
        queryCEngine<{ pulsar_id: string; mjd_ticks: number; jitter_as: number }>('/pulsar-clock/sync?pulsar=psr-j0437-4715&mjd=60912'),
        queryCEngine<{ channel_id: number; squeeze_db: number; slots_hz: number }>('/vacuum-tdm/allocate?channel=1&squeeze=15'),
        queryCEngine<{ epoch_id: string; causal_seq: number; seal_hex: string }>('/causal-cone/commit?epoch=lorentz-eu-01&seq=32001'),
      ]);
      if (psrRes.data && vtdmRes.data && ccRes.data) {
        setActionBanner(
          `Pulsar ${psrRes.data.pulsar_id} MJD#${psrRes.data.mjd_ticks} (${psrRes.data.jitter_as} as) · Vacuum Ch#${vtdmRes.data.channel_id} ${vtdmRes.data.squeeze_db}dB (${(vtdmRes.data.slots_hz / 1e12).toFixed(0)} THz) · Causal ${ccRes.data.epoch_id} S#${ccRes.data.causal_seq} (${ccRes.data.seal_hex.slice(0, 12)}…)`
        );
      }
      await fetchAllTelemetry();
    } finally {
      setIsActionRunning(false);
    }
  };

  const handleRunPhase33 = async () => {
    setIsActionRunning(true);
    try {
      const [abRes, hmRes, lpRes] = await Promise.all([
        queryCEngine<{ braid_id: string; topological_charge: number; unitary_hex: string }>('/anyon-braid/seal?braid=fib-tau-lattice-01&charge=8'),
        queryCEngine<{ boundary_id: string; entropy_bits: number; bulk_addr: string }>('/holographic-mirror/sync?boundary=ads-cft-eu-01&bits=4096'),
        queryCEngine<{ theorem_id: string; proof_steps: number; cert_hex: string }>('/lean-prover/check?theorem=cft-unitarity-inv&steps=33001'),
      ]);
      if (abRes.data && hmRes.data && lpRes.data) {
        setActionBanner(
          `Anyon ${abRes.data.braid_id} q=${abRes.data.topological_charge} (${abRes.data.unitary_hex.slice(0, 12)}…) · Holo ${hmRes.data.boundary_id} (${hmRes.data.bulk_addr}) · Lean4 ${lpRes.data.theorem_id} #${lpRes.data.proof_steps} (${lpRes.data.cert_hex.slice(0, 12)}…)`
        );
      }
      await fetchAllTelemetry();
    } finally {
      setIsActionRunning(false);
    }
  };

  const handleRunPhase34 = async () => {
    setIsActionRunning(true);
    try {
      const [fqRes, ksRes, hkRes] = await Promise.all([
        queryCEngine<{ lattice_id: string; round_id: number; threshold_bps: number }>('/floquet-qec/stabilize?lattice=honeycomb-xyz-01&round=34001'),
        queryCEngine<{ band_id: number; group_index_milli: number; bw_thz: number }>('/kramers-shaper/shape?band=1&n_milli=1050'),
        queryCEngine<{ path_id: string; transport_id: number; equiv_hex: string }>('/hott-kernel/prove?path=univalent-http-fsm&transport=34001'),
      ]);
      if (fqRes.data && ksRes.data && hkRes.data) {
        setActionBanner(
          `Floquet ${fqRes.data.lattice_id} R#${fqRes.data.round_id} (${(fqRes.data.threshold_bps / 100).toFixed(2)}%) · Kramers B#${ksRes.data.band_id} n=${(ksRes.data.group_index_milli / 1000).toFixed(3)} (${ksRes.data.bw_thz} THz) · HoTT ${hkRes.data.path_id} T#${hkRes.data.transport_id} (${hkRes.data.equiv_hex.slice(0, 12)}…)`
        );
      }
      await fetchAllTelemetry();
    } finally {
      setIsActionRunning(false);
    }
  };

  const handleRunPhase35 = async () => {
    setIsActionRunning(true);
    try {
      const [ymRes, casRes, topRes] = await Promise.all([
        queryCEngine<{ flux_id: string; gauge_rank: number; bw_gbps: number }>('/yang-mills/confine?flux=su3-flux-tube-01&rank=3'),
        queryCEngine<{ cavity_id: number; gap_nm: number; switch_ps: number }>('/casimir-switch/actuate?cavity=1&gap_nm=25'),
        queryCEngine<{ site_id: string; cohomology_epoch: number; digest_hex: string }>('/topos-ledger/glue?site=grothendieck-eu-01&epoch=35001'),
      ]);
      if (ymRes.data && casRes.data && topRes.data) {
        setActionBanner(
          `Yang-Mills ${ymRes.data.flux_id} SU(${ymRes.data.gauge_rank}) (${ymRes.data.bw_gbps} Gbps) · Casimir C#${casRes.data.cavity_id} ${casRes.data.gap_nm}nm (${casRes.data.switch_ps}ps) · Topos ${topRes.data.site_id} E#${topRes.data.cohomology_epoch} (${topRes.data.digest_hex.slice(0, 12)}…)`
        );
      }
      await fetchAllTelemetry();
    } finally {
      setIsActionRunning(false);
    }
  };

  const handleRunPhase36 = async () => {
    setIsActionRunning(true);
    try {
      const [snRes, bkRes, omRes] = await Promise.all([
        queryCEngine<{ strand_id: string; fusion_rank: number; bandwidth_bps: number }>('/string-net/fuse?strand=levin-wen-z2-01&rank=8'),
        queryCEngine<{ ring_id: number; entropy_bits: number; retained_pkts: number }>('/bekenstein-buf/absorb?ring=1&bits=4096'),
        queryCEngine<{ axiom_id: string; ord_epoch: number; cert_hex: string }>('/omega-prover/prove?axiom=omega-fsm-induct&epoch=36001'),
      ]);
      if (snRes.data && bkRes.data && omRes.data) {
        setActionBanner(
          `String-Net ${snRes.data.strand_id} R=${snRes.data.fusion_rank} (${(snRes.data.bandwidth_bps / 1e12).toFixed(1)} Tbps) · Bekenstein Ring#${bkRes.data.ring_id} ${bkRes.data.entropy_bits}b (${(bkRes.data.retained_pkts / 1e6).toFixed(2)}M pkts) · Omega ${omRes.data.axiom_id} E#${omRes.data.ord_epoch} (${omRes.data.cert_hex.slice(0, 12)}…)`
        );
      }
      await fetchAllTelemetry();
    } finally {
      setIsActionRunning(false);
    }
  };

  const handleRunPhase37 = async () => {
    setIsActionRunning(true);
    try {
      const [mrRes, saRes, mlRes] = await Promise.all([
        queryCEngine<{ tensor_id: string; scale_depth: number; throughput_gbps: number }>('/mera-router/renormalize?tensor=mera-ads-eu-01&depth=16'),
        queryCEngine<{ cavity_id: number; field_kv_m: number; gain_mbps: number }>('/schwinger-amp/amplify?cavity=1&field=2400'),
        queryCEngine<{ term_id: string; univ_epoch: number; proof_hex: string }>('/martinlof-kernel/check?term=pi-type-http-fsm&epoch=37001'),
      ]);
      if (mrRes.data && saRes.data && mlRes.data) {
        setActionBanner(
          `MERA ${mrRes.data.tensor_id} D=${mrRes.data.scale_depth} (${(mrRes.data.throughput_gbps / 1000).toFixed(1)} Tbps) · Schwinger C#${saRes.data.cavity_id} ${saRes.data.field_kv_m}kV/m (${(saRes.data.gain_mbps / 1e6).toFixed(2)} Tbps) · Martin-Löf ${mlRes.data.term_id} E#${mlRes.data.univ_epoch} (${mlRes.data.proof_hex.slice(0, 12)}…)`
        );
      }
      await fetchAllTelemetry();
    } finally {
      setIsActionRunning(false);
    }
  };

  const handleRunPhase38 = async () => {
    setIsActionRunning(true);
    try {
      const [tqRes, syRes, cuRes] = await Promise.all([
        queryCEngine<{ manifold_id: string; genus: number; throughput_gbps: number }>('/tqft-cobordism/glue?manifold=atiyah-segal-g2-eu&genus=4'),
        queryCEngine<{ manifold_dim: number; flux_quanta: number; invariant_kbps: number }>('/symplectic-noether/conserve?dim=6&quanta=4096'),
        queryCEngine<{ modality_id: string; epoch: number; proof_hex: string }>('/cubical-modal/prove?modality=flat-box-http-fsm&epoch=38001'),
      ]);
      if (tqRes.data && syRes.data && cuRes.data) {
        setActionBanner(
          `TQFT ${tqRes.data.manifold_id} g=${tqRes.data.genus} (${(tqRes.data.throughput_gbps / 1000).toFixed(1)} Tbps) · Symplectic D=${syRes.data.manifold_dim} Q=${syRes.data.flux_quanta} (${(syRes.data.invariant_kbps / 1e9).toFixed(2)} Tbps) · Cubical ${cuRes.data.modality_id} E#${cuRes.data.epoch} (${cuRes.data.proof_hex.slice(0, 12)}…)`
        );
      }
      await fetchAllTelemetry();
    } finally {
      setIsActionRunning(false);
    }
  };

  const handleRunPhase39 = async () => {
    setIsActionRunning(true);
    try {
      const [sgRes, ldRes, bgRes] = await Promise.all([
        queryCEngine<{ groupoid_id: string; simplex_dim: number; throughput_gbps: number }>('/segal-space/route?groupoid=segal-kan-inf-01&dim=8'),
        queryCEngine<{ gate_id: number; entropy_pj: number; ballistic_mpps: number }>('/landauer-buf/switch?gate=1&pj=12'),
        queryCEngine<{ stream_id: string; coind_epoch: number; proof_hex: string }>('/bisim-guard/prove?stream=later-http-stream&epoch=39001'),
      ]);
      if (sgRes.data && ldRes.data && bgRes.data) {
        setActionBanner(
          `Segal ${sgRes.data.groupoid_id} d=${sgRes.data.simplex_dim} (${(sgRes.data.throughput_gbps / 1000).toFixed(1)} Tbps) · Landauer G#${ldRes.data.gate_id} ${ldRes.data.entropy_pj}pJ (${(ldRes.data.ballistic_mpps / 1000).toFixed(2)} Bpps) · Bisim ${bgRes.data.stream_id} E#${bgRes.data.coind_epoch} (${bgRes.data.proof_hex.slice(0, 12)}…)`
        );
      }
      await fetchAllTelemetry();
    } finally {
      setIsActionRunning(false);
    }
  };

  const handleRunPhase40 = async () => {
    setIsActionRunning(true);
    try {
      const [opRes, hpRes, duRes] = await Promise.all([
        queryCEngine<{ operad_id: string; arity: number; throughput_gbps: number }>('/operad-router/route?operad=dendroid-inf-01&arity=12'),
        queryCEngine<{ horizon_id: number; temp_mk: number; bulk_mpps: number }>('/hawking-page/balance?horizon=1&temp_mk=250'),
        queryCEngine<{ cat_id: string; epoch: number; proof_hex: string }>('/directed-univ/prove?cat=segal-bicat-http&epoch=40001'),
      ]);
      if (opRes.data && hpRes.data && duRes.data) {
        setActionBanner(
          `Operad ${opRes.data.operad_id} a=${opRes.data.arity} (${(opRes.data.throughput_gbps / 1000).toFixed(1)} Tbps) · Hawking H#${hpRes.data.horizon_id} ${hpRes.data.temp_mk}mK (${(hpRes.data.bulk_mpps / 1000).toFixed(2)} Bpps) · Directed ${duRes.data.cat_id} E#${duRes.data.epoch} (${duRes.data.proof_hex.slice(0, 12)}…)`
        );
      }
      await fetchAllTelemetry();
    } finally {
      setIsActionRunning(false);
    }
  };

  const handleRunPhase41 = async () => {
    setIsActionRunning(true);
    try {
      const [dsRes, kbRes, sdRes] = await Promise.all([
        queryCEngine<{ stack_id: string; cotangent_dim: number; throughput_gbps: number }>('/derived-stack/route?stack=etale-derived-01&dim=12'),
        queryCEngine<{ contour_id: number; action_fj: number; rate_mpps: number }>('/keldysh-buf/buffer?contour=1&action_fj=120'),
        queryCEngine<{ bundle_id: string; epoch: number; proof_hex: string }>('/synthetic-diff/prove?bundle=kock-lawvere-http&epoch=41001'),
      ]);
      if (dsRes.data && kbRes.data && sdRes.data) {
        setActionBanner(
          `Derived ${dsRes.data.stack_id} d=${dsRes.data.cotangent_dim} (${(dsRes.data.throughput_gbps / 1000).toFixed(1)} Tbps) · Keldysh C#${kbRes.data.contour_id} ${kbRes.data.action_fj}fJ (${(kbRes.data.rate_mpps / 1000).toFixed(2)} Bpps) · SynthDiff ${sdRes.data.bundle_id} E#${sdRes.data.epoch} (${sdRes.data.proof_hex.slice(0, 12)}…)`
        );
      }
      await fetchAllTelemetry();
    } finally {
      setIsActionRunning(false);
    }
  };

  const totalStatusResponses = metrics
    ? metrics.http_status_200 + metrics.http_status_401 + metrics.http_status_404 + metrics.http_status_429
    : 0;

  const pct = (val: number) =>
    totalStatusResponses > 0 ? Math.max(0, Math.round((val / totalStatusResponses) * 1000) / 10) : 0;

  // Compute rolling SVG sparkline coordinates for requests_total delta or cumulative values
  const reqDeltas = history.map((pt, i) => (i === 0 ? 0 : Math.max(0, pt.requests - history[i - 1].requests)));
  const maxDelta = Math.max(1, ...reqDeltas);
  const sparkWidth = 520;
  const sparkHeight = 96;
  const sparkPoints =
    history.length > 1
      ? reqDeltas
          .map((d, idx) => {
            const x = (idx / (history.length - 1)) * sparkWidth;
            const y = sparkHeight - 10 - (d / maxDelta) * (sparkHeight - 20);
            return `${x.toFixed(1)},${y.toFixed(1)}`;
          })
          .join(' ')
      : `0,${sparkHeight - 10} ${sparkWidth},${sparkHeight - 10}`;

  const latencyMax = Math.max(1, ...history.map((h) => h.latencyMs));
  const latencyPoints =
    history.length > 1
      ? history
          .map((pt, idx) => {
            const x = (idx / (history.length - 1)) * sparkWidth;
            const y = sparkHeight - 10 - (pt.latencyMs / latencyMax) * (sparkHeight - 20);
            return `${x.toFixed(1)},${y.toFixed(1)}`;
          })
          .join(' ')
      : `0,${sparkHeight - 10} ${sparkWidth},${sparkHeight - 10}`;

  return (
    <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8 space-y-6">
      {/* Top Control Header */}
      <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 flex flex-col lg:flex-row items-start lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-xs font-mono text-emerald-400">
            <Activity className="w-4 h-4" />
            <span className="font-bold">LIVE C11 TELEMETRY & CLOUD MESH OBSERVABILITY</span>
            <span className="text-slate-500">·</span>
            <span className="text-slate-400">Last Scrape: {lastUpdated}</span>
          </div>
          <h2 className="text-xl font-bold text-white tracking-tight">
            SHE Real-Time Kernel & Proxy Telemetry Dashboard
          </h2>
          <p className="text-xs text-slate-400">
            Directly polling <code className="text-emerald-300 font-mono">/metrics-json</code>,{' '}
            <code className="text-emerald-300 font-mono">/proxy-pool-status</code>,{' '}
            <code className="text-emerald-300 font-mono">/mtls-status</code>,{' '}
            <code className="text-emerald-300 font-mono">/self-heal-status</code>, and{' '}
            <code className="text-emerald-300 font-mono">/cloud-mesh-status</code> from port 8899.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            onClick={() => setAutoRefresh(!autoRefresh)}
            className={`px-3 py-1.5 text-xs font-mono rounded-md border transition-colors ${
              autoRefresh
                ? 'bg-emerald-950/70 text-emerald-300 border-emerald-700/80'
                : 'bg-slate-900 text-slate-400 border-slate-700'
            }`}
          >
            {autoRefresh ? 'Auto-Poll: 2s ON' : 'Auto-Poll: PAUSED'}
          </button>

          <button
            onClick={() => fetchAllTelemetry(true)}
            disabled={isRefreshing}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-md transition-colors disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-emerald-400 ${isRefreshing ? 'animate-spin' : ''}`} />
            <span>Refresh All</span>
          </button>

          <button
            onClick={handleTriggerSpliceAndMtls}
            disabled={isActionRunning}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-sky-950 bg-sky-400 hover:bg-sky-300 rounded-md transition-colors disabled:opacity-50"
          >
            <Zap className="w-3.5 h-3.5 fill-current" />
            <span>Probe Splice & mTLS</span>
          </button>

          <button
            onClick={handleSyncXdsAndProfile}
            disabled={isActionRunning}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-purple-950 bg-purple-400 hover:bg-purple-300 rounded-md transition-colors disabled:opacity-50"
          >
            <Activity className="w-3.5 h-3.5" />
            <span>Sync xDS & Profile</span>
          </button>

          <button
            onClick={handleRunDpuZkRdma}
            disabled={isActionRunning}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-amber-950 bg-amber-400 hover:bg-amber-300 rounded-md transition-colors disabled:opacity-50"
          >
            <Cpu className="w-3.5 h-3.5" />
            <span>DPU · ZK · RDMA</span>
          </button>

          <button
            onClick={handleRunCpoBbrFormal}
            disabled={isActionRunning}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-cyan-950 bg-cyan-400 hover:bg-cyan-300 rounded-md transition-colors disabled:opacity-50"
          >
            <ShieldCheck className="w-3.5 h-3.5" />
            <span>CPO · BBRv3 · Formal</span>
          </button>

          <button
            onClick={handleRunAfxdpFedReplay}
            disabled={isActionRunning}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-indigo-950 bg-indigo-400 hover:bg-indigo-300 rounded-md transition-colors disabled:opacity-50"
          >
            <Network className="w-3.5 h-3.5" />
            <span>AF_XDP · Fed · Replay</span>
          </button>

          <button
            onClick={handleRunPhase19}
            disabled={isActionRunning}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-teal-950 bg-teal-400 hover:bg-teal-300 rounded-md transition-colors disabled:opacity-50"
          >
            <Lock className="w-3.5 h-3.5" />
            <span>TEE · Neuro · Vault</span>
          </button>

          <button
            onClick={handleRunPhase20}
            disabled={isActionRunning}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-fuchsia-950 bg-fuchsia-400 hover:bg-fuchsia-300 rounded-md transition-colors disabled:opacity-50"
          >
            <Cpu className="w-3.5 h-3.5" />
            <span>GPU · ML-DSA · Snap</span>
          </button>

          <button
            onClick={handleRunPhase21}
            disabled={isActionRunning}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-rose-950 bg-rose-400 hover:bg-rose-300 rounded-md transition-colors disabled:opacity-50"
          >
            <Layers className="w-3.5 h-3.5" />
            <span>CXL · Orbital · MPC</span>
          </button>

          <button
            onClick={handleRunPhase22}
            disabled={isActionRunning}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-orange-950 bg-orange-400 hover:bg-orange-300 rounded-md transition-colors disabled:opacity-50"
          >
            <Zap className="w-3.5 h-3.5" />
            <span>CXL-RDMA · QKD · Synth</span>
          </button>

          <button
            onClick={handleRunPhase23}
            disabled={isActionRunning}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-lime-950 bg-lime-400 hover:bg-lime-300 rounded-md transition-colors disabled:opacity-50"
          >
            <ShieldCheck className="w-3.5 h-3.5" />
            <span>AllReduce · Ledger · Chaos</span>
          </button>

          <button
            onClick={handleRunPhase24}
            disabled={isActionRunning}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-violet-950 bg-violet-400 hover:bg-violet-300 rounded-md transition-colors disabled:opacity-50"
          >
            <Cpu className="w-3.5 h-3.5" />
            <span>HV · BFT · Carbon</span>
          </button>

          <button
            onClick={handleRunPhase25}
            disabled={isActionRunning}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-sky-950 bg-sky-300 hover:bg-sky-200 rounded-md transition-colors disabled:opacity-50"
          >
            <Zap className="w-3.5 h-3.5" />
            <span>ZK Optical · Migrate · Thermal</span>
          </button>

          <button
            onClick={handleRunPhase26}
            disabled={isActionRunning}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-fuchsia-950 bg-fuchsia-300 hover:bg-fuchsia-200 rounded-md transition-colors disabled:opacity-50"
          >
            <Activity className="w-3.5 h-3.5" />
            <span>QRepeater · Sched · AI Receipt</span>
          </button>

          <button
            onClick={handleRunPhase27}
            disabled={isActionRunning}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-emerald-950 bg-emerald-300 hover:bg-emerald-200 rounded-md transition-colors disabled:opacity-50"
          >
            <Cpu className="w-3.5 h-3.5" />
            <span>Orbital AI · Silicon · Bio Quorum</span>
          </button>

          <button
            onClick={handleRunPhase28}
            disabled={isActionRunning}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-amber-950 bg-amber-300 hover:bg-amber-200 rounded-md transition-colors disabled:opacity-50"
          >
            <ShieldCheck className="w-3.5 h-3.5" />
            <span>AGI Fabric · Heal · Invariance</span>
          </button>

          <button
            onClick={handleRunPhase29}
            disabled={isActionRunning}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-cyan-950 bg-cyan-300 hover:bg-cyan-200 rounded-md transition-colors disabled:opacity-50"
          >
            <Sparkles className="w-3.5 h-3.5" />
            <span>Cryo · Lagrange · CHERI</span>
          </button>

          <button
            onClick={handleRunPhase30}
            disabled={isActionRunning}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-indigo-950 bg-indigo-300 hover:bg-indigo-200 rounded-md transition-colors disabled:opacity-50"
          >
            <Network className="w-3.5 h-3.5" />
            <span>Swarm · Neutrino · RTL</span>
          </button>

          <button
            onClick={handleRunPhase31}
            disabled={isActionRunning}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-violet-950 bg-violet-300 hover:bg-violet-200 rounded-md transition-colors disabled:opacity-50"
          >
            <Zap className="w-3.5 h-3.5" />
            <span>Oort · Adiabatic · MicroHV</span>
          </button>

          <button
            onClick={handleRunPhase32}
            disabled={isActionRunning}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-emerald-950 bg-emerald-300 hover:bg-emerald-200 rounded-md transition-colors disabled:opacity-50"
          >
            <Sparkles className="w-3.5 h-3.5" />
            <span>Pulsar · Vacuum · Causal</span>
          </button>

          <button
            onClick={handleRunPhase33}
            disabled={isActionRunning}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-cyan-950 bg-cyan-300 hover:bg-cyan-200 rounded-md transition-colors disabled:opacity-50"
          >
            <ShieldCheck className="w-3.5 h-3.5" />
            <span>Anyon · Holo · Lean4</span>
          </button>

          <button
            onClick={handleRunPhase34}
            disabled={isActionRunning}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-fuchsia-950 bg-fuchsia-300 hover:bg-fuchsia-200 rounded-md transition-colors disabled:opacity-50"
          >
            <Sparkles className="w-3.5 h-3.5" />
            <span>Floquet · Kramers · HoTT</span>
          </button>

          <button
            onClick={handleRunPhase35}
            disabled={isActionRunning}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-teal-950 bg-teal-300 hover:bg-teal-200 rounded-md transition-colors disabled:opacity-50"
          >
            <Sparkles className="w-3.5 h-3.5" />
            <span>Yang-Mills · Casimir · Topos</span>
          </button>

          <button
            onClick={handleRunPhase36}
            disabled={isActionRunning}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-cyan-950 bg-cyan-300 hover:bg-cyan-200 rounded-md transition-colors disabled:opacity-50"
          >
            <Sparkles className="w-3.5 h-3.5" />
            <span>String-Net · Bekenstein · Omega</span>
          </button>

          <button
            onClick={handleRunPhase37}
            disabled={isActionRunning}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-amber-950 bg-amber-300 hover:bg-amber-200 rounded-md transition-colors disabled:opacity-50"
          >
            <Sparkles className="w-3.5 h-3.5" />
            <span>MERA · Schwinger · Martin-Löf</span>
          </button>

          <button
            onClick={handleRunPhase38}
            disabled={isActionRunning}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-violet-950 bg-violet-300 hover:bg-violet-200 rounded-md transition-colors disabled:opacity-50"
          >
            <Sparkles className="w-3.5 h-3.5" />
            <span>TQFT · Symplectic · Cubical</span>
          </button>

          <button
            onClick={handleRunPhase39}
            disabled={isActionRunning}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-rose-950 bg-rose-300 hover:bg-rose-200 rounded-md transition-colors disabled:opacity-50"
          >
            <Sparkles className="w-3.5 h-3.5" />
            <span>Segal · Landauer · Bisim</span>
          </button>

          <button
            onClick={handleRunPhase40}
            disabled={isActionRunning}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-sky-950 bg-sky-300 hover:bg-sky-200 rounded-md transition-colors disabled:opacity-50"
          >
            <Sparkles className="w-3.5 h-3.5" />
            <span>Operad · Hawking · Directed</span>
          </button>

          <button
            onClick={handleRunPhase41}
            disabled={isActionRunning}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-indigo-950 bg-indigo-300 hover:bg-indigo-200 rounded-md transition-colors disabled:opacity-50"
          >
            <Sparkles className="w-3.5 h-3.5" />
            <span>Derived · Keldysh · Diff</span>
          </button>

          <button
            onClick={handleHotReload}
            disabled={isActionRunning}
            className="flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold text-slate-950 bg-emerald-400 hover:bg-emerald-300 rounded-md transition-colors disabled:opacity-50"
          >
            <RotateCw className={`w-3.5 h-3.5 ${isActionRunning ? 'animate-spin' : ''}`} />
            <span>Zero-Downtime Reload</span>
          </button>
        </div>
      </div>

      {cAuthRequired && (
        <form
          onSubmit={handleApplyEngineBasicAuth}
          className="bg-amber-950/40 border border-amber-700/60 rounded-xl px-4 py-3 flex flex-col lg:flex-row lg:items-center justify-between gap-3 text-xs text-amber-200"
        >
          <div className="flex items-start gap-2.5">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
            <div>
              <div className="font-semibold">Port 8899 Telemetry Requires Engine Basic Auth (`401`)</div>
              <div className="text-amber-300/80">
                Protected metrics and module status endpoints fail closed unless <code className="font-mono">SHE_AUTH_USER</code> &amp; <code className="font-mono">SHE_AUTH_PASS</code> are set in the server environment or supplied for this browser session.
              </div>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <input
              type="text"
              placeholder="SHE_AUTH_USER"
              value={cAuthUserInput}
              onChange={(e) => setCAuthUserInput(e.target.value)}
              className="px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 text-slate-200 font-mono text-xs w-36 focus:outline-none focus:border-amber-500"
            />
            <input
              type="password"
              placeholder="SHE_AUTH_PASS"
              value={cAuthPassInput}
              onChange={(e) => setCAuthPassInput(e.target.value)}
              className="px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 text-slate-200 font-mono text-xs w-36 focus:outline-none focus:border-amber-500"
            />
            <button
              type="submit"
              className="px-3 py-1.5 rounded bg-amber-500 hover:bg-amber-400 text-slate-950 font-semibold transition-colors"
            >
              Authenticate Telemetry
            </button>
          </div>
        </form>
      )}

      {actionBanner && (
        <div className="bg-emerald-950/50 border border-emerald-700/70 rounded-xl px-4 py-3 flex items-center gap-2.5 text-xs font-mono text-emerald-300">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{actionBanner}</span>
        </div>
      )}

      {/* Primary KPI Grid */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-4 space-y-1.5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Engine Uptime & Plugins</span>
            <Server className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-white tabular-nums">
            {metrics ? formatDuration(metrics.uptime_seconds) : '--'}
          </div>
          <div className="text-[11px] font-mono text-emerald-400">
            {metrics ? `${metrics.plugins_loaded} C11 Plugins Active` : 'Awaiting metrics...'}
          </div>
        </div>

        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-4 space-y-1.5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Total Requests / Conns</span>
            <Activity className="w-4 h-4 text-sky-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-white tabular-nums">
            {metrics ? metrics.requests_total.toLocaleString() : '--'}
          </div>
          <div className="text-[11px] font-mono text-slate-400">
            {metrics
              ? `${metrics.connections_total} total · ${metrics.connections_active} active FDs`
              : 'Awaiting metrics...'}
          </div>
        </div>

        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-4 space-y-1.5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>eBPF SOCKMAP Hit Ratio</span>
            <Network className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-emerald-400 tabular-nums">
            {proxyPool ? `${proxyPool.hit_ratio_pct.toFixed(2)}%` : '--'}
          </div>
          <div className="text-[11px] font-mono text-slate-400">
            {proxyPool
              ? `${proxyPool.pool_hits.toLocaleString()} hits / ${proxyPool.pool_misses.toLocaleString()} misses`
              : 'Awaiting pool...'}
          </div>
        </div>

        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-4 space-y-1.5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>TLS Listener & mTLS</span>
            <Lock className={`w-4 h-4 ${sslStatus?.listener_tls ? 'text-emerald-400' : 'text-amber-400'}`} />
          </div>
          <div className={`text-xl font-bold font-mono tabular-nums ${sslStatus?.listener_tls ? 'text-emerald-400' : 'text-white'}`}>
            {sslStatus
              ? sslStatus.listener_tls
                ? `Native TLS :${sslStatus.tls_port}`
                : 'Plaintext / Proxy TLS'
              : mtls
                ? mtls.certs_verified.toLocaleString()
                : '--'}
          </div>
          <div className="text-[11px] font-mono text-slate-400 truncate">
            {sslStatus
              ? `${sslStatus.min_tls_version}-${sslStatus.max_tls_version} · ALPN ${sslStatus.alpn_protocols?.[0] ?? 'http/1.1'} · mTLS ${mtls?.verify_client_mode ?? sslStatus.mtls_verify_mode ?? 'off'} (${mtls ? mtls.certs_verified : 0})${sslStatus.crl_loaded ? ' · CRL' : ''}${sslStatus.tls_reloads ? ` · ${sslStatus.tls_reloads} reload` : ''}`
              : mtls
                ? `mTLS ${mtls.verify_client_mode} · ${mtls.certs_rejected} rejected`
                : 'Awaiting OpenSSL...'}
          </div>
        </div>
      </div>

      {/* Secondary KPI Row: Bytes RX/TX, Hot Reloads, Security Blocks, Cloud Mesh */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-4 flex items-center justify-between">
          <div>
            <span className="text-xs text-slate-400">Socket I/O Throughput (RX / TX)</span>
            <div className="text-lg font-bold font-mono text-white mt-1 tabular-nums">
              {metrics
                ? `${formatBytes(metrics.bytes_read_total)} / ${formatBytes(metrics.bytes_written_total)}`
                : '--'}
            </div>
            <span className="text-[11px] font-mono text-slate-500">
              {metrics ? `${metrics.scrapes_total} Prometheus scrapes served` : ''}
            </span>
          </div>
          <Cpu className="w-8 h-8 text-sky-400/70" />
        </div>

        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-4 flex items-center justify-between">
          <div>
            <span className="text-xs text-slate-400">Self-Heal & SIGHUP Hot Reloads</span>
            <div className="text-lg font-bold font-mono text-white mt-1 tabular-nums">
              {metrics ? `${metrics.config_reloads_total} Reloads` : '--'}
            </div>
            <span className="text-[11px] font-mono text-emerald-400">
              {selfHeal
                ? `${selfHeal.health_checks_passed} checks · ${selfHeal.fd_leaks_prevented} FD leaks prevented`
                : ''}
            </span>
          </div>
          <ShieldCheck className="w-8 h-8 text-emerald-400/70" />
        </div>

        <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-4 flex items-center justify-between">
          <div>
            <span className="text-xs text-slate-400">Cloud Mesh Pod & Rate Guards</span>
            <div className="text-lg font-bold font-mono text-white mt-1">
              {cloudMesh ? `${cloudMesh.cluster_id} (${cloudMesh.status})` : '--'}
            </div>
            <span className="text-[11px] font-mono text-slate-400">
              {metrics
                ? `429 Rate Blocks: ${metrics.security_rate_blocks_total} · Host Rejects: ${metrics.security_host_rejections_total}`
                : ''}
            </span>
          </div>
          <Container className="w-8 h-8 text-purple-400/70" />
        </div>
      </div>

      {/* Sparklines & HTTP Status Distribution */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Rolling Telemetry Sparkline */}
        <div className="lg:col-span-7 bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white">Rolling Request Delta & Scrape Latency</h3>
              <p className="text-[11px] text-slate-400 font-mono">
                Last {history.length} sampling intervals (2s cadence)
              </p>
            </div>
            <div className="flex items-center gap-4 text-[11px] font-mono">
              <span className="flex items-center gap-1.5 text-emerald-400">
                <span className="w-2.5 h-0.5 bg-emerald-400 inline-block" />
                Req/interval
              </span>
              <span className="flex items-center gap-1.5 text-sky-400">
                <span className="w-2.5 h-0.5 bg-sky-400 inline-block" />
                Latency (ms)
              </span>
            </div>
          </div>

          <div className="bg-slate-950 border border-slate-800/80 rounded-lg p-3">
            <svg viewBox={`0 0 ${sparkWidth} ${sparkHeight}`} className="w-full h-28 overflow-visible">
              <line x1="0" y1={sparkHeight - 10} x2={sparkWidth} y2={sparkHeight - 10} stroke="#1e293b" strokeWidth="1" />
              <line x1="0" y1={sparkHeight / 2} x2={sparkWidth} y2={sparkHeight / 2} stroke="#1e293b" strokeDasharray="4 4" strokeWidth="1" />
              <polyline
                fill="none"
                stroke="#34d399"
                strokeWidth="2.2"
                strokeLinejoin="round"
                strokeLinecap="round"
                points={sparkPoints}
              />
              <polyline
                fill="none"
                stroke="#38bdf8"
                strokeWidth="1.6"
                strokeDasharray="3 3"
                strokeLinejoin="round"
                points={latencyPoints}
              />
            </svg>
          </div>

          <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
            <span>
              Peak Interval Delta: <strong className="text-emerald-400">{Math.max(0, ...reqDeltas)} reqs</strong>
            </span>
            <span>
              Latest Roundtrip: <strong className="text-sky-400">{history[history.length - 1]?.latencyMs ?? 0} ms</strong>
            </span>
          </div>
        </div>

        {/* HTTP Status Distribution & Sandbox/mTLS */}
        <div className="lg:col-span-5 bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold text-white">HTTP Response Status Distribution</h3>
            <span className="text-[11px] font-mono text-slate-400 tabular-nums">
              {totalStatusResponses.toLocaleString()} tracked
            </span>
          </div>

          <div className="h-3 w-full rounded-full overflow-hidden bg-slate-950 border border-slate-800 flex">
            <div
              className="bg-emerald-500 transition-all"
              style={{ width: `${metrics ? pct(metrics.http_status_200) : 0}%` }}
              title="200 OK"
            />
            <div
              className="bg-amber-400 transition-all"
              style={{ width: `${metrics ? pct(metrics.http_status_401) : 0}%` }}
              title="401 Unauthorized"
            />
            <div
              className="bg-sky-400 transition-all"
              style={{ width: `${metrics ? pct(metrics.http_status_404) : 0}%` }}
              title="404 Not Found"
            />
            <div
              className="bg-rose-500 transition-all"
              style={{ width: `${metrics ? pct(metrics.http_status_429) : 0}%` }}
              title="429 Rate Limited"
            />
          </div>

          <div className="grid grid-cols-2 gap-2.5 text-xs font-mono">
            <div className="bg-slate-950/70 border border-slate-800/80 rounded-lg p-2.5 flex items-center justify-between">
              <span className="text-emerald-400">200 OK</span>
              <span className="text-white font-bold tabular-nums">
                {metrics ? `${metrics.http_status_200} (${pct(metrics.http_status_200)}%)` : '--'}
              </span>
            </div>
            <div className="bg-slate-950/70 border border-slate-800/80 rounded-lg p-2.5 flex items-center justify-between">
              <span className="text-amber-400">401 Auth</span>
              <span className="text-white font-bold tabular-nums">
                {metrics ? `${metrics.http_status_401} (${pct(metrics.http_status_401)}%)` : '--'}
              </span>
            </div>
            <div className="bg-slate-950/70 border border-slate-800/80 rounded-lg p-2.5 flex items-center justify-between">
              <span className="text-sky-400">404 Missing</span>
              <span className="text-white font-bold tabular-nums">
                {metrics ? `${metrics.http_status_404} (${pct(metrics.http_status_404)}%)` : '--'}
              </span>
            </div>
            <div className="bg-slate-950/70 border border-slate-800/80 rounded-lg p-2.5 flex items-center justify-between">
              <span className="text-rose-400">429 Limited</span>
              <span className="text-white font-bold tabular-nums">
                {metrics ? `${metrics.http_status_429} (${pct(metrics.http_status_429)}%)` : '--'}
              </span>
            </div>
          </div>

          {/* Sandbox & mTLS Summary */}
          <div className="pt-2 border-t border-slate-800 space-y-2 text-xs font-mono">
            <div className="flex items-center justify-between">
              <span className="text-slate-400">Sandbox Profile</span>
              <span className="text-emerald-300">{sandbox?.profile_name || '--'}</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-400">Landlock / Syscalls</span>
              <span className="text-slate-200">
                {sandbox ? `ABI v${sandbox.landlock_abi_version} · ${sandbox.allowed_syscalls_count} allow / ${sandbox.blocked_syscalls_count} deny` : '--'}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-400">Last Verified SPIFFE</span>
              <span className="text-sky-300 truncate max-w-[230px]" title={mtls?.last_spiffe_id}>
                {mtls?.last_spiffe_id || '--'}
              </span>
            </div>
          </div>
        </div>
      </div>

      {/* eBPF SOCKMAP Upstream Connection Pool Table */}
      <div className="bg-slate-900/70 border border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 bg-slate-900 border-b border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div className="flex items-center gap-2.5">
            <Layers className="w-4 h-4 text-emerald-400" />
            <div>
              <h3 className="text-sm font-bold text-white">
                eBPF SOCKMAP Persistent Upstream Keep-Alive Pool (mod_proxy_pool)
              </h3>
              <p className="text-[11px] font-mono text-slate-400">
                {proxyPool ? `${proxyPool.pool_name} · ${proxyPool.slot_count} kernel-spliced slots` : 'Loading upstream slot map...'}
              </p>
            </div>
          </div>
          {cloudMesh && (
            <div className="flex items-center gap-2 text-[11px] font-mono px-2.5 py-1 rounded bg-slate-950 border border-slate-800 text-slate-300">
              {cloudMesh.status === 'READY' ? (
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
              ) : (
                <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
              )}
              <span>
                {cloudMesh.namespace} · {cloudMesh.container_image} · {cloudMesh.probes_served} probes
              </span>
            </div>
          )}
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse font-mono text-xs">
            <thead>
              <tr className="border-b border-slate-800 bg-slate-950/60 text-slate-400 text-[11px]">
                <th className="px-5 py-2.5 font-medium">Slot</th>
                <th className="px-5 py-2.5 font-medium">Upstream Backend</th>
                <th className="px-5 py-2.5 font-medium">State</th>
                <th className="px-5 py-2.5 font-medium">eBPF SOCKMAP</th>
                <th className="px-5 py-2.5 font-medium text-right">Requests Reused</th>
                <th className="px-5 py-2.5 font-medium text-right">Bytes Spliced</th>
              </tr>
            </thead>
            <tbody>
              {(proxyPool?.slots || []).map((slot) => (
                <tr key={slot.slot_id} className="border-b border-slate-800/60 hover:bg-slate-800/30">
                  <td className="px-5 py-2.5 text-emerald-400 font-bold">#{slot.slot_id}</td>
                  <td className="px-5 py-2.5 text-slate-200">{slot.backend}</td>
                  <td className="px-5 py-2.5">
                    <span
                      className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                        slot.in_use
                          ? 'bg-sky-950/80 text-sky-300 border border-sky-800/70'
                          : 'bg-emerald-950/70 text-emerald-400 border border-emerald-800/70'
                      }`}
                    >
                      {slot.in_use ? 'ACTIVE_SPLICE' : 'IDLE_KEEPALIVE'}
                    </span>
                  </td>
                  <td className="px-5 py-2.5 text-slate-300">
                    {slot.sockmap ? 'BPF_MAP_ATTACHED' : 'DETACHED'}
                  </td>
                  <td className="px-5 py-2.5 text-right text-slate-200 tabular-nums">
                    {slot.reused.toLocaleString()}
                  </td>
                  <td className="px-5 py-2.5 text-right text-emerald-300 tabular-nums">
                    {formatBytes(slot.bytes_spliced)}
                  </td>
                </tr>
              ))}
              {(!proxyPool || proxyPool.slots.length === 0) && (
                <tr>
                  <td colSpan={6} className="px-5 py-8 text-center text-slate-500">
                    Waiting for mod_proxy_pool slot telemetry from SHE C11 engine...
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Phase 15: Multi-Region xDS Control Plane, io_uring & eBPF Flamegraph Profiler */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 bg-slate-900/70 border border-slate-800 rounded-xl overflow-hidden">
          <div className="px-5 py-3.5 bg-slate-900 border-b border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-bold text-white">
                Multi-Region xDS Control Plane & Canary Clusters (mod_xds)
              </h3>
              <p className="text-[11px] font-mono text-slate-400">
                {xds
                  ? `${xds.control_plane_uri} · Version ${xds.snapshot_version} (${xds.nonce})`
                  : 'Loading xDS snapshot...'}
              </p>
            </div>
            {ioUring && (
              <span className="text-[11px] font-mono px-2.5 py-1 rounded bg-emerald-950/60 border border-emerald-800/70 text-emerald-300">
                io_uring SQ/CQ: {ioUring.sq_entries}/{ioUring.cq_entries} · {formatBytes(ioUring.zero_copy_send_bytes)} ZC
              </span>
            )}
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse font-mono text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-950/60 text-slate-400 text-[11px]">
                  <th className="px-4 py-2.5 font-medium">Region POP</th>
                  <th className="px-4 py-2.5 font-medium">Endpoint</th>
                  <th className="px-4 py-2.5 font-medium">Traffic Split</th>
                  <th className="px-4 py-2.5 font-medium">RTT</th>
                  <th className="px-4 py-2.5 font-medium text-right">Routed</th>
                </tr>
              </thead>
              <tbody>
                {(xds?.regions || []).map((reg) => (
                  <tr key={reg.region_id} className="border-b border-slate-800/60 hover:bg-slate-800/30">
                    <td className="px-4 py-2.5 text-emerald-400 font-bold">{reg.region_id}</td>
                    <td className="px-4 py-2.5 text-slate-300">{reg.endpoint}</td>
                    <td className="px-4 py-2.5">
                      <span className="text-slate-200">{reg.primary_pct}%</span>
                      <span className="text-slate-500"> / </span>
                      <span className="text-purple-300">{reg.canary_pct}% canary</span>
                    </td>
                    <td className="px-4 py-2.5 text-sky-300 tabular-nums">{reg.rtt_ms}ms</td>
                    <td className="px-4 py-2.5 text-right text-slate-200 tabular-nums">
                      {reg.routed_requests.toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="lg:col-span-5 bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white">eBPF Flamegraph Hotspots (mod_profiler)</h3>
              <p className="text-[11px] font-mono text-slate-400">
                {profiler
                  ? `${profiler.total_samples.toLocaleString()} samples @ ${profiler.sample_freq_hz} Hz · ${profiler.alert_state}`
                  : 'Loading CPU stack profile...'}
              </p>
            </div>
            <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-emerald-950 text-emerald-300 border border-emerald-800">
              {profiler?.alert_state || 'OK'}
            </span>
          </div>

          <div className="space-y-3">
            {(profiler?.hotspots || []).map((hs) => (
              <div key={hs.stack} className="space-y-1">
                <div className="flex items-center justify-between text-[11px] font-mono">
                  <span className="text-slate-300 truncate max-w-[290px]" title={hs.stack}>
                    {hs.stack}
                  </span>
                  <span className="text-emerald-400 font-bold tabular-nums">{hs.cpu_pct.toFixed(1)}%</span>
                </div>
                <div className="h-2 w-full rounded bg-slate-950 border border-slate-800 overflow-hidden">
                  <div
                    className="h-full bg-gradient-to-r from-emerald-500 to-sky-400 transition-all"
                    style={{ width: `${Math.min(100, hs.cpu_pct)}%` }}
                  />
                </div>
              </div>
            ))}
          </div>

          {ioUring && (
            <div className="pt-3 border-t border-slate-800 flex items-center justify-between text-[11px] font-mono text-slate-400">
              <span>io_uring Syscall Batches Saved</span>
              <span className="text-emerald-300 font-bold tabular-nums">
                {ioUring.syscall_batches_saved.toLocaleString()}
              </span>
            </div>
          )}
        </div>
      </div>

      {/* Phase 16: Hardware SmartNIC DPU, Zero-Knowledge Attestation & RDMA RoCEv2 */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-6 bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white">
                SmartNIC DPU Offload & ZK Compliance (mod_dpu_offload + mod_zk_attest)
              </h3>
              <p className="text-[11px] font-mono text-slate-400">
                {dpu ? `${dpu.dpu_device} · ${dpu.arm_cores} ARM cores · ${dpu.waf_regex_rules} WAF regex rules` : 'Loading DPU telemetry...'}
              </p>
            </div>
            <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-amber-950 text-amber-300 border border-amber-800">
              {dpu ? `${dpu.total_flows_offloaded.toLocaleString()} HW Flows` : '--'}
            </span>
          </div>

          <div className="grid grid-cols-2 gap-3 text-xs font-mono">
            <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1">
              <span className="text-slate-400 text-[11px]">Packets HW-Fastpathed</span>
              <div className="text-base font-bold text-emerald-400 tabular-nums">
                {dpu ? dpu.total_packets_fastpathed.toLocaleString() : '--'}
              </div>
            </div>
            <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1">
              <span className="text-slate-400 text-[11px]">ZK Proofs Verified ({zk?.avg_verify_us ?? 0} us)</span>
              <div className="text-base font-bold text-sky-400 tabular-nums">
                {zk ? zk.proofs_verified.toLocaleString() : '--'}
              </div>
            </div>
          </div>

          <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1.5 text-xs font-mono">
            <div className="flex items-center justify-between">
              <span className="text-slate-400">Circuit / Claim</span>
              <span className="text-purple-300">{zk ? `${zk.circuit_id} · ${zk.last_claim}` : '--'}</span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-400 shrink-0">SHA-256 Commitment</span>
              <span className="text-emerald-300 truncate" title={zk?.last_commitment_hex}>
                {zk?.last_commitment_hex || '--'}
              </span>
            </div>
          </div>
        </div>

        <div className="lg:col-span-6 bg-slate-900/70 border border-slate-800 rounded-xl overflow-hidden">
          <div className="px-5 py-3.5 bg-slate-900 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white">RDMA RoCEv2 Cross-Rack DMA (mod_rdma)</h3>
              <p className="text-[11px] font-mono text-slate-400">
                {rdma ? `${rdma.hca_device} · ${rdma.transport} @ ${rdma.link_gbps} Gbps` : 'Loading RDMA HCA...'}
              </p>
            </div>
            <span className="text-[11px] font-mono text-emerald-300 font-bold tabular-nums">
              {rdma ? `${formatBytes(rdma.total_dma_bytes)} DMA` : '--'}
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse font-mono text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-950/60 text-slate-400 text-[11px]">
                  <th className="px-4 py-2 font-medium">QP</th>
                  <th className="px-4 py-2 font-medium">Remote Rack</th>
                  <th className="px-4 py-2 font-medium">Remote Key</th>
                  <th className="px-4 py-2 font-medium text-right">WRs</th>
                  <th className="px-4 py-2 font-medium text-right">DMA Sent</th>
                </tr>
              </thead>
              <tbody>
                {(rdma?.qps || []).map((qp) => (
                  <tr key={qp.qp_num} className="border-b border-slate-800/60 hover:bg-slate-800/30">
                    <td className="px-4 py-2 text-amber-300 font-bold">#{qp.qp_num}</td>
                    <td className="px-4 py-2 text-slate-200">{qp.remote_rack}</td>
                    <td className="px-4 py-2 text-slate-400">{qp.remote_rkey}</td>
                    <td className="px-4 py-2 text-right text-slate-300 tabular-nums">{qp.wr_posted.toLocaleString()}</td>
                    <td className="px-4 py-2 text-right text-emerald-300 tabular-nums">{formatBytes(qp.dma_bytes)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Phase 17: Exascale Co-Packaged Optics, BBRv3 Neural Pacing & Formal Proof Kernel */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-6 bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white">
                Co-Packaged Optics & Formal Proof Kernel (mod_cpo + mod_formal_fsm)
              </h3>
              <p className="text-[11px] font-mono text-slate-400">
                {cpo ? `${cpo.fabric_name} · ${cpo.total_lanes}x400G Lanes · BER 10^(${cpo.avg_ber_exponent})` : 'Loading CPO silicon photonics...'}
              </p>
            </div>
            <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-cyan-950 text-cyan-300 border border-cyan-800">
              {cpo ? `${cpo.aggregate_gbps} Gbps` : '--'}
            </span>
          </div>

          <div className="grid grid-cols-2 gap-3 text-xs font-mono">
            <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1">
              <span className="text-slate-400 text-[11px]">FSM Invariants Verified</span>
              <div className="text-base font-bold text-emerald-400 tabular-nums">
                {formal ? formal.invariants_checked.toLocaleString() : '--'}
              </div>
              <span className="text-[10px] text-slate-500">
                {formal ? `${formal.violations_detected} violations · ${formal.proof_runs.toLocaleString()} QED runs` : ''}
              </span>
            </div>
            <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1">
              <span className="text-slate-400 text-[11px]">Optical Lane Tuning Ops</span>
              <div className="text-base font-bold text-cyan-400 tabular-nums">
                {cpo ? cpo.tuning_ops.toLocaleString() : '--'}
              </div>
              <span className="text-[10px] text-slate-500">
                {formal ? formal.last_verdict : 'Awaiting solver...'}
              </span>
            </div>
          </div>

          <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1.5 text-xs font-mono">
            <div className="flex items-center justify-between">
              <span className="text-slate-400">Solver Engine</span>
              <span className="text-cyan-300">{formal?.solver_engine || '--'}</span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-400 shrink-0">Proof Digest SHA-256</span>
              <span className="text-emerald-300 truncate" title={formal?.last_proof_digest}>
                {formal?.last_proof_digest || '--'}
              </span>
            </div>
          </div>
        </div>

        <div className="lg:col-span-6 bg-slate-900/70 border border-slate-800 rounded-xl overflow-hidden">
          <div className="px-5 py-3.5 bg-slate-900 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white">Autonomous eBPF BBRv3 Neural Pacing (mod_bbrv3)</h3>
              <p className="text-[11px] font-mono text-slate-400">
                {bbr ? `${bbr.algorithm} · ${bbr.total_pacing_updates.toLocaleString()} updates` : 'Loading BBRv3 telemetry...'}
              </p>
            </div>
            <span className="text-[11px] font-mono text-cyan-300 font-bold tabular-nums">
              {bbr ? `${bbr.microbursts_smoothed.toLocaleString()} bursts smoothed` : '--'}
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse font-mono text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-950/60 text-slate-400 text-[11px]">
                  <th className="px-4 py-2 font-medium">Flow</th>
                  <th className="px-4 py-2 font-medium">State Phase</th>
                  <th className="px-4 py-2 font-medium">MinRTT</th>
                  <th className="px-4 py-2 font-medium text-right">Gain</th>
                  <th className="px-4 py-2 font-medium text-right">Pacing Rate</th>
                </tr>
              </thead>
              <tbody>
                {(bbr?.flows || []).map((fl) => (
                  <tr key={fl.flow_id} className="border-b border-slate-800/60 hover:bg-slate-800/30">
                    <td className="px-4 py-2 text-cyan-300 font-bold">#{fl.flow_id}</td>
                    <td className="px-4 py-2 text-slate-200">{fl.phase}</td>
                    <td className="px-4 py-2 text-sky-300 tabular-nums">{fl.min_rtt_us} us</td>
                    <td className="px-4 py-2 text-right text-slate-300 tabular-nums">{fl.pacing_gain.toFixed(2)}x</td>
                    <td className="px-4 py-2 text-right text-emerald-300 tabular-nums">
                      {(fl.pacing_rate_bps / 1e9).toFixed(1)} Gbps
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Phase 18: AF_XDP UMEM Zero-Copy, Multi-Cluster Federation & Deterministic Replay */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-6 bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white">
                AF_XDP UMEM Ring & Replay Tracer (mod_afxdp + mod_replay)
              </h3>
              <p className="text-[11px] font-mono text-slate-400">
                {afxdp ? `${afxdp.mode} · ${afxdp.total_umem_frames.toLocaleString()} frames · ${afxdp.total_zero_copy_pkts.toLocaleString()} ZC pkts` : 'Loading AF_XDP UMEM...'}
              </p>
            </div>
            <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-indigo-950 text-indigo-300 border border-indigo-800">
              {replay ? `${replay.events_recorded} Traced` : '--'}
            </span>
          </div>

          <div className="grid grid-cols-2 gap-3 text-xs font-mono">
            <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1">
              <span className="text-slate-400 text-[11px]">AF_XDP Zero-Copy Rings</span>
              <div className="text-base font-bold text-indigo-300 tabular-nums">
                {afxdp ? `${afxdp.rings.length} Active Queues` : '--'}
              </div>
              <span className="text-[10px] text-slate-500">
                {afxdp ? `${afxdp.frame_size}B aligned UMEM frames` : ''}
              </span>
            </div>
            <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1">
              <span className="text-slate-400 text-[11px]">Deterministic Replays Verified</span>
              <div className="text-base font-bold text-emerald-400 tabular-nums">
                {replay ? replay.replays_verified.toLocaleString() : '--'}
              </div>
              <span className="text-[10px] text-slate-500">
                {replay?.recent_events?.[replay.recent_events.length - 1]
                  ? `Latest: ${replay.recent_events[replay.recent_events.length - 1].path}`
                  : 'FNV1a-64 trace ring'}
              </span>
            </div>
          </div>
        </div>

        <div className="lg:col-span-6 bg-slate-900/70 border border-slate-800 rounded-xl overflow-hidden">
          <div className="px-5 py-3.5 bg-slate-900 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white">Multi-Cluster Policy Federation (mod_federation)</h3>
              <p className="text-[11px] font-mono text-slate-400">
                {federation ? `${federation.mesh_id} · Global Epoch #${federation.global_epoch}` : 'Loading Federation mesh...'}
              </p>
            </div>
            <span className="text-[11px] font-mono text-indigo-300 font-bold tabular-nums">
              {federation ? `${federation.failovers_executed} failovers` : '--'}
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse font-mono text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-950/60 text-slate-400 text-[11px]">
                  <th className="px-4 py-2 font-medium">Cluster</th>
                  <th className="px-4 py-2 font-medium">Region</th>
                  <th className="px-4 py-2 font-medium">SLA</th>
                  <th className="px-4 py-2 font-medium">Epoch</th>
                  <th className="px-4 py-2 font-medium">SHA-256 Policy</th>
                </tr>
              </thead>
              <tbody>
                {(federation?.clusters || []).map((cl) => (
                  <tr key={cl.cluster_id} className="border-b border-slate-800/60 hover:bg-slate-800/30">
                    <td className="px-4 py-2 text-indigo-300 font-bold">{cl.cluster_id}</td>
                    <td className="px-4 py-2 text-slate-200">{cl.region}</td>
                    <td className="px-4 py-2 text-emerald-400 tabular-nums">{cl.sla_ms}ms</td>
                    <td className="px-4 py-2 text-slate-300 tabular-nums">#{cl.epoch}</td>
                    <td className="px-4 py-2 text-slate-400 truncate max-w-[140px]" title={cl.policy_digest}>
                      {cl.policy_digest}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Phase 19: Confidential Computing Enclaves, Neuromorphic Edge & Ephemeral KeyVault */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-6 bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white">
                Confidential TEE Enclave & KeyVault (mod_enclave + mod_keyvault)
              </h3>
              <p className="text-[11px] font-mono text-slate-400">
                {enclave ? `${enclave.tee_platform} · TCB ${enclave.tcb_version} · Debug Disabled` : 'Loading TEE attestation...'}
              </p>
            </div>
            <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-teal-950 text-teal-300 border border-teal-800">
              {enclave ? `${enclave.quotes_verified.toLocaleString()} Verified` : '--'}
            </span>
          </div>

          <div className="grid grid-cols-2 gap-3 text-xs font-mono">
            <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1">
              <span className="text-slate-400 text-[11px]">Hardware-Sealed TLS Keys</span>
              <div className="text-base font-bold text-teal-300 tabular-nums">
                {keyvault ? keyvault.sealed_keys_total.toLocaleString() : '--'}
              </div>
              <span className="text-[10px] text-slate-500">
                {keyvault ? `${keyvault.sealing_cipher} · Epoch #${keyvault.rotation_epoch}` : ''}
              </span>
            </div>
            <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1">
              <span className="text-slate-400 text-[11px]">Last Sealed Ephemeral Key</span>
              <div className="text-sm font-bold text-emerald-400 truncate" title={keyvault?.last_sealed_key_id}>
                {keyvault?.last_sealed_key_id || '--'}
              </div>
              <span className="text-[10px] text-slate-500">
                {keyvault ? `Tenant: ${keyvault.last_tenant}` : ''}
              </span>
            </div>
          </div>

          <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1.5 text-xs font-mono">
            <div className="flex items-center justify-between">
              <span className="text-slate-400">Attestation Nonce / Rejected</span>
              <span className="text-teal-300">
                {enclave ? `${enclave.last_nonce} · ${enclave.quotes_rejected} rejected` : '--'}
              </span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-400 shrink-0">TEE SHA-256 Measurement</span>
              <span className="text-emerald-300 truncate" title={enclave?.last_measurement_hex}>
                {enclave?.last_measurement_hex || '--'}
              </span>
            </div>
          </div>
        </div>

        <div className="lg:col-span-6 bg-slate-900/70 border border-slate-800 rounded-xl overflow-hidden">
          <div className="px-5 py-3.5 bg-slate-900 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white">Neuromorphic STDP Edge Classifier (mod_neuro_edge)</h3>
              <p className="text-[11px] font-mono text-slate-400">
                {neuro ? `${neuro.model_name} · Fire >= ${neuro.fire_threshold_mv}mV` : 'Loading STDP synapses...'}
              </p>
            </div>
            <span className="text-[11px] font-mono text-teal-300 font-bold tabular-nums">
              {neuro ? `${neuro.anomalies_fired.toLocaleString()} spikes dropped` : '--'}
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse font-mono text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-950/60 text-slate-400 text-[11px]">
                  <th className="px-4 py-2 font-medium">Synapse Flow</th>
                  <th className="px-4 py-2 font-medium">ISI (us)</th>
                  <th className="px-4 py-2 font-medium">Membrane</th>
                  <th className="px-4 py-2 font-medium text-right">STDP Verdict</th>
                </tr>
              </thead>
              <tbody>
                {(neuro?.neurons || []).map((nr) => (
                  <tr key={nr.flow_id} className="border-b border-slate-800/60 hover:bg-slate-800/30">
                    <td className="px-4 py-2 text-teal-300 font-bold">#{nr.flow_id}</td>
                    <td className="px-4 py-2 text-slate-200 tabular-nums">{nr.isi_us} us</td>
                    <td className="px-4 py-2 text-sky-300 tabular-nums">{nr.membrane_mv} mV</td>
                    <td className="px-4 py-2 text-right">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                          nr.verdict === 'SPIKE_ANOMALY_DROP'
                            ? 'bg-rose-950/80 text-rose-300 border border-rose-800/70'
                            : 'bg-emerald-950/70 text-emerald-400 border border-emerald-800/70'
                        }`}
                      >
                        {nr.verdict}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Phase 20: Confidential GPU TEE, ML-DSA-87 Control Mesh & Cross-Region RDMA Snapshots */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-6 bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white">
                Confidential GPU TEE & ML-DSA-87 Mesh (mod_gpu_tee + mod_mldsa_mesh)
              </h3>
              <p className="text-[11px] font-mono text-slate-400">
                {gpuTee ? `${gpuTee.driver_mode} · ${gpuTee.devices.length} GPUs NVLink Isolated` : 'Loading GPU TEE...'}
              </p>
            </div>
            <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-fuchsia-950 text-fuchsia-300 border border-fuchsia-800">
              {mldsa ? `${mldsa.envelopes_verified.toLocaleString()} Signed` : '--'}
            </span>
          </div>

          <div className="grid grid-cols-2 gap-3 text-xs font-mono">
            <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1">
              <span className="text-slate-400 text-[11px]">GPU Tensor Contexts Attested</span>
              <div className="text-base font-bold text-fuchsia-300 tabular-nums">
                {gpuTee ? gpuTee.contexts_attested.toLocaleString() : '--'}
              </div>
              <span className="text-[10px] text-slate-500">
                {gpuTee?.devices?.[0] ? `${gpuTee.devices[0].model_tag} (${gpuTee.devices[0].vram_gb}GB)` : ''}
              </span>
            </div>
            <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1">
              <span className="text-slate-400 text-[11px]">PQC Control Plane Suite</span>
              <div className="text-sm font-bold text-emerald-400 truncate" title={mldsa?.suite_name}>
                {mldsa?.suite_name || '--'}
              </div>
              <span className="text-[10px] text-slate-500">
                {mldsa ? `${mldsa.pqc_standard} · Signer: ${mldsa.last_signer}` : ''}
              </span>
            </div>
          </div>

          <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1.5 text-xs font-mono">
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-400 shrink-0">GPU#0 NVLink Context Digest</span>
              <span className="text-fuchsia-300 truncate" title={gpuTee?.devices?.[0]?.context_digest}>
                {gpuTee?.devices?.[0]?.context_digest || '--'}
              </span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-400 shrink-0">Ed25519+ML-DSA Composite Sig</span>
              <span className="text-emerald-300 truncate" title={mldsa?.last_signature_hex}>
                {mldsa?.last_signature_hex || '--'}
              </span>
            </div>
          </div>
        </div>

        <div className="lg:col-span-6 bg-slate-900/70 border border-slate-800 rounded-xl overflow-hidden">
          <div className="px-5 py-3.5 bg-slate-900 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white">Cross-Region RDMA State Snapshots (mod_rdma_snap)</h3>
              <p className="text-[11px] font-mono text-slate-400">
                {rdmaSnap ? `${rdmaSnap.transport} · ${formatBytes(rdmaSnap.bytes_replicated)} synced` : 'Loading RDMA snapshots...'}
              </p>
            </div>
            <span className="text-[11px] font-mono text-fuchsia-300 font-bold tabular-nums">
              {rdmaSnap ? `${rdmaSnap.snapshots_committed.toLocaleString()} commits` : '--'}
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse font-mono text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-950/60 text-slate-400 text-[11px]">
                  <th className="px-4 py-2 font-medium">Snapshot ID</th>
                  <th className="px-4 py-2 font-medium">Region</th>
                  <th className="px-4 py-2 font-medium">Seq</th>
                  <th className="px-4 py-2 font-medium">Merkle SHA-256</th>
                </tr>
              </thead>
              <tbody>
                {(rdmaSnap?.snapshots || []).map((sn) => (
                  <tr key={sn.region} className="border-b border-slate-800/60 hover:bg-slate-800/30">
                    <td className="px-4 py-2 text-fuchsia-300 font-bold">{sn.snap_id}</td>
                    <td className="px-4 py-2 text-slate-200">{sn.region}</td>
                    <td className="px-4 py-2 text-sky-300 tabular-nums">#{sn.state_seq}</td>
                    <td className="px-4 py-2 text-emerald-300 truncate max-w-[160px]" title={sn.merkle_root}>
                      {sn.merkle_root}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Phase 21: Sub-Microsecond CXL 3.1 Fabric, Confidential MPC Telemetry & Orbital OISL Mesh */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-6 bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white">
                CXL 3.1 Coherent Fabric & Confidential MPC (mod_cxl_fabric + mod_mpc_telemetry)
              </h3>
              <p className="text-[11px] font-mono text-slate-400">
                {cxlFabric ? `${cxlFabric.cxl_spec} · ${formatBytes(cxlFabric.total_alloc_bytes)} allocated` : 'Loading CXL 3.1 fabric...'}
              </p>
            </div>
            <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-rose-950 text-rose-300 border border-rose-800">
              {cxlFabric ? `${cxlFabric.total_alloc_ops.toLocaleString()} Ops` : '--'}
            </span>
          </div>

          <div className="grid grid-cols-2 gap-3 text-xs font-mono">
            <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1">
              <span className="text-slate-400 text-[11px]">KV Cache Pool Latency</span>
              <div className="text-base font-bold text-rose-300 tabular-nums">
                {cxlFabric?.pools?.[0] ? `${cxlFabric.pools[0].access_ns} ns` : '--'}
              </div>
              <span className="text-[10px] text-slate-500">
                {cxlFabric?.last_fabric_addr || '--'}
              </span>
            </div>
            <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1">
              <span className="text-slate-400 text-[11px]">SPDZ 3-Party MPC Sum</span>
              <div className="text-base font-bold text-emerald-400 tabular-nums">
                {mpcTelemetry ? mpcTelemetry.cumulative_blinded_sum.toLocaleString() : '--'}
              </div>
              <span className="text-[10px] text-slate-500">
                {mpcTelemetry ? `${mpcTelemetry.party_quorum}-Party · ${mpcTelemetry.rounds_aggregated.toLocaleString()} rounds` : ''}
              </span>
            </div>
          </div>

          <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1.5 text-xs font-mono">
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-400 shrink-0">Active CXL Pool[0..3]</span>
              <span className="text-rose-300 truncate">
                {cxlFabric ? cxlFabric.pools.map((p) => `${p.label}(${p.access_ns}ns)`).join(' · ') : '--'}
              </span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-400 shrink-0">MPC SHA-256 Transcript ({mpcTelemetry?.last_cohort || '--'})</span>
              <span className="text-emerald-300 truncate" title={mpcTelemetry?.last_transcript_hex}>
                {mpcTelemetry?.last_transcript_hex || '--'}
              </span>
            </div>
          </div>
        </div>

        <div className="lg:col-span-6 bg-slate-900/70 border border-slate-800 rounded-xl overflow-hidden">
          <div className="px-5 py-3.5 bg-slate-900 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white">Orbital Optical Laser Mesh (mod_orbital_mesh)</h3>
              <p className="text-[11px] font-mono text-slate-400">
                {orbitalMesh ? `${orbitalMesh.constellation_id} · ${orbitalMesh.doppler_resyncs.toLocaleString()} OPLL resyncs` : 'Loading OISL mesh...'}
              </p>
            </div>
            <span className="text-[11px] font-mono text-rose-300 font-bold tabular-nums">
              {orbitalMesh ? `${orbitalMesh.frames_relayed.toLocaleString()} frames` : '--'}
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse font-mono text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-950/60 text-slate-400 text-[11px]">
                  <th className="px-4 py-2 font-medium">Satellite</th>
                  <th className="px-4 py-2 font-medium">Orbit</th>
                  <th className="px-4 py-2 font-medium">Doppler</th>
                  <th className="px-4 py-2 font-medium">SNR</th>
                  <th className="px-4 py-2 font-medium text-right">Wave Lock</th>
                </tr>
              </thead>
              <tbody>
                {(orbitalMesh?.links || []).map((lk) => (
                  <tr key={lk.sat_id} className="border-b border-slate-800/60 hover:bg-slate-800/30">
                    <td className="px-4 py-2 text-rose-300 font-bold">{lk.sat_id}</td>
                    <td className="px-4 py-2 text-slate-200">{lk.orbit_shell}</td>
                    <td className="px-4 py-2 text-amber-300 tabular-nums">{lk.doppler_khz} kHz</td>
                    <td className="px-4 py-2 text-sky-300 tabular-nums">{lk.snr_db} dB</td>
                    <td className="px-4 py-2 text-right">
                      <span className="px-2 py-0.5 rounded text-[10px] font-semibold bg-emerald-950/70 text-emerald-400 border border-emerald-800/70">
                        {lk.wave_lock}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Phase 22: Zero-Copy CXL-over-RDMA Tensor Bridge, Satellite QKD & Formal Policy Synthesis */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-6 bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white">
                CXL-over-RDMA 800G & Formal Policy Synth (mod_cxl_rdma + mod_policy_synth)
              </h3>
              <p className="text-[11px] font-mono text-slate-400">
                {cxlRdma ? `${cxlRdma.bridge_fabric} · ${formatBytes(cxlRdma.total_bytes_bridged)} bridged` : 'Loading CXL-RDMA bridge...'}
              </p>
            </div>
            <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-orange-950 text-orange-300 border border-orange-800">
              {cxlRdma ? `${cxlRdma.total_transfers.toLocaleString()} Transfers` : '--'}
            </span>
          </div>

          <div className="grid grid-cols-2 gap-3 text-xs font-mono">
            <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1">
              <span className="text-slate-400 text-[11px]">Rack#0 Coherent Bridge RTT</span>
              <div className="text-base font-bold text-orange-300 tabular-nums">
                {cxlRdma?.bridges?.[0] ? `${cxlRdma.bridges[0].rtt_ns} ns (${cxlRdma.link_gbps}G)` : '--'}
              </div>
              <span className="text-[10px] text-slate-500">
                {cxlRdma?.last_rkey || '--'}
              </span>
            </div>
            <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1">
              <span className="text-slate-400 text-[11px]">eBPF Formal Policies Synthesized</span>
              <div className="text-base font-bold text-emerald-400 tabular-nums">
                {policySynth ? policySynth.policies_synthesized.toLocaleString() : '--'}
              </div>
              <span className="text-[10px] text-slate-500">
                {policySynth ? `Avg ${policySynth.avg_ebpf_insns} BPF insns · ${policySynth.policies_rejected} rejected` : ''}
              </span>
            </div>
          </div>

          <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1.5 text-xs font-mono">
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-400 shrink-0">Active Rack Bridges</span>
              <span className="text-orange-300 truncate">
                {cxlRdma ? cxlRdma.bridges.map((b) => `P${b.src_pool}->R${b.remote_rack}(${b.rtt_ns}ns)`).join(' · ') : '--'}
              </span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-400 shrink-0">Z3 QED Proof ({policySynth?.last_intent || '--'})</span>
              <span className="text-emerald-300 truncate" title={policySynth?.last_proof_sha256}>
                {policySynth?.last_proof_sha256 || '--'}
              </span>
            </div>
          </div>
        </div>

        <div className="lg:col-span-6 bg-slate-900/70 border border-slate-800 rounded-xl overflow-hidden">
          <div className="px-5 py-3.5 bg-slate-900 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white">Orbital-to-Terrestrial BB84 QKD Handoff (mod_orbital_qkd)</h3>
              <p className="text-[11px] font-mono text-slate-400">
                {orbitalQkd ? `${orbitalQkd.protocol} · ${(orbitalQkd.photon_key_bits_pool / 1048576).toFixed(2)} Mb entropy` : 'Loading Orbital QKD...'}
              </p>
            </div>
            <span className="text-[11px] font-mono text-orange-300 font-bold tabular-nums">
              {orbitalQkd ? `${orbitalQkd.handoffs_completed.toLocaleString()} handoffs` : '--'}
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse font-mono text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-950/60 text-slate-400 text-[11px]">
                  <th className="px-4 py-2 font-medium">Satellite</th>
                  <th className="px-4 py-2 font-medium">Ground Station</th>
                  <th className="px-4 py-2 font-medium">QBER</th>
                  <th className="px-4 py-2 font-medium">BB84 Key SHA-256</th>
                </tr>
              </thead>
              <tbody>
                {(orbitalQkd?.relays || []).map((rl) => (
                  <tr key={rl.sat_id} className="border-b border-slate-800/60 hover:bg-slate-800/30">
                    <td className="px-4 py-2 text-orange-300 font-bold">{rl.sat_id}</td>
                    <td className="px-4 py-2 text-slate-200">{rl.ground_station}</td>
                    <td className="px-4 py-2 text-sky-300 tabular-nums">{(rl.qber_bps / 100).toFixed(2)}%</td>
                    <td className="px-4 py-2 text-emerald-300 truncate max-w-[160px]" title={rl.key_sha256}>
                      {rl.key_sha256}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Phase 23: Photonic Tensor Collective AllReduce, Sovereign TEE Audit Ledger & Chaos Governor */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-6 bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white">
                Photonic Ring-AllReduce & TEE Merkle Ledger (mod_photonic_allreduce + mod_tee_ledger)
              </h3>
              <p className="text-[11px] font-mono text-slate-400">
                {photonicAllReduce ? `${photonicAllReduce.fabric_name} · ${formatBytes(photonicAllReduce.total_tensor_bytes)} reduced` : 'Loading Photonic AllReduce...'}
              </p>
            </div>
            <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-lime-950 text-lime-300 border border-lime-800">
              {photonicAllReduce ? `${photonicAllReduce.total_steps.toLocaleString()} Steps` : '--'}
            </span>
          </div>

          <div className="grid grid-cols-2 gap-3 text-xs font-mono">
            <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1">
              <span className="text-slate-400 text-[11px]">All-Optical Collective Step</span>
              <div className="text-base font-bold text-lime-300 tabular-nums">
                {photonicAllReduce ? `${photonicAllReduce.last_step_ns} ns (Ring #${photonicAllReduce.last_ring_id})` : '--'}
              </div>
              <span className="text-[10px] text-slate-500">
                {photonicAllReduce?.rings?.[0] ? `${photonicAllReduce.rings[0].topology} · ${photonicAllReduce.rings[0].wavelength_gbps}G` : ''}
              </span>
            </div>
            <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1">
              <span className="text-slate-400 text-[11px]">TEE Audit Ledger Commits</span>
              <div className="text-base font-bold text-emerald-400 tabular-nums">
                {teeLedger ? teeLedger.entries_committed.toLocaleString() : '--'}
              </div>
              <span className="text-[10px] text-slate-500">
                {teeLedger ? `${teeLedger.entries_rejected} rejected (tamper guard)` : ''}
              </span>
            </div>
          </div>

          <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1.5 text-xs font-mono">
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-400 shrink-0">Active AllReduce Rings</span>
              <span className="text-lime-300 truncate">
                {photonicAllReduce ? photonicAllReduce.rings.map((r) => `R${r.ring_id}:${r.ranks}r(${r.last_step_ns}ns)`).join(' · ') : '--'}
              </span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-400 shrink-0">Latest TEE Merkle Root</span>
              <span className="text-emerald-300 truncate" title={teeLedger?.latest_merkle_root}>
                {teeLedger?.latest_merkle_root || '--'}
              </span>
            </div>
          </div>
        </div>

        <div className="lg:col-span-6 bg-slate-900/70 border border-slate-800 rounded-xl overflow-hidden">
          <div className="px-5 py-3.5 bg-slate-900 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white">Autonomous Chaos & Drain Governor (mod_chaos_governor)</h3>
              <p className="text-[11px] font-mono text-slate-400">
                {chaosGovernor ? `${chaosGovernor.governor_id} · Blast Cap <= ${chaosGovernor.blast_radius_cap_pct}%` : 'Loading Chaos Governor...'}
              </p>
            </div>
            <span className="text-[11px] font-mono text-lime-300 font-bold tabular-nums">
              {chaosGovernor ? `${chaosGovernor.zero_loss_recoveries.toLocaleString()} zero-loss` : '--'}
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse font-mono text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-950/60 text-slate-400 text-[11px]">
                  <th className="px-4 py-2 font-medium">Fault Vector</th>
                  <th className="px-4 py-2 font-medium">Impact</th>
                  <th className="px-4 py-2 font-medium">Drain Time</th>
                  <th className="px-4 py-2 font-medium text-right">Verdict</th>
                </tr>
              </thead>
              <tbody>
                {(chaosGovernor?.drills || []).map((dr) => (
                  <tr key={dr.fault_type} className="border-b border-slate-800/60 hover:bg-slate-800/30">
                    <td className="px-4 py-2 text-lime-300 font-bold">{dr.fault_type}</td>
                    <td className="px-4 py-2 text-slate-200 tabular-nums">{dr.target_pct}%</td>
                    <td className="px-4 py-2 text-sky-300 tabular-nums">{dr.recovery_us} us</td>
                    <td className="px-4 py-2 text-right">
                      <span className="px-2 py-0.5 rounded text-[10px] font-semibold bg-emerald-950/70 text-emerald-400 border border-emerald-800/70">
                        {dr.verdict}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Phase 24: Photonic Hypervisor, Threshold ML-DSA-87 + BFT Consensus & Carbon SLA Optimizer */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-6 bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white">
                Photonic Hypervisor & Threshold BFT (mod_photonic_hv + mod_threshold_bft)
              </h3>
              <p className="text-[11px] font-mono text-slate-400">
                {photonicHv ? `${photonicHv.hypervisor_id} · ${photonicHv.total_pages_sliced.toLocaleString()} pages sliced` : 'Loading Photonic HV...'}
              </p>
            </div>
            <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-violet-950 text-violet-300 border border-violet-800">
              {photonicHv ? `${photonicHv.total_slices.toLocaleString()} Slices` : '--'}
            </span>
          </div>

          <div className="grid grid-cols-2 gap-3 text-xs font-mono">
            <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1">
              <span className="text-slate-400 text-[11px]">Latest VFabric Slice</span>
              <div className="text-sm font-bold text-violet-300 truncate" title={photonicHv?.last_vfabric_id}>
                {photonicHv?.last_vfabric_id || '--'}
              </div>
              <span className="text-[10px] text-slate-500">
                {photonicHv ? `Tenant #${photonicHv.last_tenant_id} · ${photonicHv.slices?.[0]?.latency_ns ?? 112}ns` : ''}
              </span>
            </div>
            <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1">
              <span className="text-slate-400 text-[11px]">ML-DSA-87 + BFT Checkpoints</span>
              <div className="text-base font-bold text-emerald-400 tabular-nums">
                {thresholdBft ? thresholdBft.checkpoints_sealed.toLocaleString() : '--'}
              </div>
              <span className="text-[10px] text-slate-500">
                {thresholdBft ? `Quorum ${thresholdBft.last_quorum} POPs · ${thresholdBft.checkpoints_rejected} rejected` : ''}
              </span>
            </div>
          </div>

          <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1.5 text-xs font-mono">
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-400 shrink-0">Active HV Isolation Modes</span>
              <span className="text-violet-300 truncate">
                {photonicHv ? photonicHv.slices.map((s) => `T${s.tenant_id}:${s.isolation_mode}`).join(' · ') : '--'}
              </span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-400 shrink-0">Threshold BFT Sig ({thresholdBft?.last_epoch_id || '--'})</span>
              <span className="text-emerald-300 truncate" title={thresholdBft?.last_sig_hex}>
                {thresholdBft?.last_sig_hex || '--'}
              </span>
            </div>
          </div>
        </div>

        <div className="lg:col-span-6 bg-slate-900/70 border border-slate-800 rounded-xl overflow-hidden">
          <div className="px-5 py-3.5 bg-slate-900 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white">Carbon-Footprint SLA Eco Router (mod_carbon_sla)</h3>
              <p className="text-[11px] font-mono text-slate-400">
                {carbonSla ? `${carbonSla.optimizer_id} · Avg ${carbonSla.avg_gco2_kwh} gCO2/kWh` : 'Loading Carbon SLA...'}
              </p>
            </div>
            <span className="text-[11px] font-mono text-violet-300 font-bold tabular-nums">
              {carbonSla ? `${carbonSla.routing_decisions.toLocaleString()} routed` : '--'}
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse font-mono text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-950/60 text-slate-400 text-[11px]">
                  <th className="px-4 py-2 font-medium">Region Grid</th>
                  <th className="px-4 py-2 font-medium">Intensity</th>
                  <th className="px-4 py-2 font-medium">Budget</th>
                  <th className="px-4 py-2 font-medium text-right">SLA Tier</th>
                </tr>
              </thead>
              <tbody>
                {(carbonSla?.regions || []).map((rg) => (
                  <tr key={rg.region} className="border-b border-slate-800/60 hover:bg-slate-800/30">
                    <td className="px-4 py-2 text-violet-300 font-bold">{rg.region}</td>
                    <td className="px-4 py-2 text-slate-200 tabular-nums">{rg.gco2_kwh} gCO2</td>
                    <td className="px-4 py-2 text-sky-300 tabular-nums">{rg.mw_allocated} MW</td>
                    <td className="px-4 py-2 text-right">
                      <span className="px-2 py-0.5 rounded text-[10px] font-semibold bg-emerald-950/70 text-emerald-400 border border-emerald-800/70">
                        {rg.sla_tier}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Phase 25: Zero-Knowledge Optical Switch, Sovereign Enclave Migration & Thermal/Power Guard */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-6 bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white">
                ZK Optical Switch &amp; Sovereign Mesh (mod_zk_optical + mod_sovereign_migrate)
              </h3>
              <p className="text-[11px] font-mono text-slate-400">
                {zkOptical ? `${zkOptical.switch_id} · ${zkOptical.frames_proven.toLocaleString()} frames proven` : 'Loading ZK Optical Switch...'}
              </p>
            </div>
            <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-sky-950 text-sky-300 border border-sky-800">
              {sovereignMigrate ? `${sovereignMigrate.total_migrations.toLocaleString()} Handoffs` : '--'}
            </span>
          </div>

          <div className="grid grid-cols-2 gap-3 text-xs font-mono">
            <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1">
              <span className="text-slate-400 text-[11px]">Latest ZK Optical Frame</span>
              <div className="text-sm font-bold text-sky-300 truncate" title={zkOptical?.last_proof_hex}>
                {zkOptical ? `λ#${zkOptical.last_lambda_id} · ${zkOptical.last_policy_tag}` : '--'}
              </div>
              <span className="text-[10px] text-slate-500">
                {zkOptical ? `${zkOptical.lanes?.[0]?.switch_ps ?? 14}ps · ${zkOptical.proofs_rejected} rejected` : ''}
              </span>
            </div>
            <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1">
              <span className="text-slate-400 text-[11px]">Last Sovereign Migration</span>
              <div className="text-base font-bold text-emerald-400 tabular-nums">
                {sovereignMigrate ? `${sovereignMigrate.last_migration_us} us` : '--'}
              </div>
              <span className="text-[10px] text-slate-500 truncate block">
                {sovereignMigrate ? `${sovereignMigrate.last_src} -> ${sovereignMigrate.last_dst}` : ''}
              </span>
            </div>
          </div>

          <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1.5 text-xs font-mono">
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-400 shrink-0">Active DWDM ZK Lanes</span>
              <span className="text-sky-300 truncate">
                {zkOptical ? zkOptical.lanes.map((l) => `λ${l.lambda_id}:${l.band_nm}(${l.switch_ps}ps)`).join(' · ') : '--'}
              </span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-400 shrink-0">Latest ZK Proof SHA-256</span>
              <span className="text-emerald-300 truncate" title={zkOptical?.last_proof_hex}>
                {zkOptical?.last_proof_hex || '--'}
              </span>
            </div>
          </div>
        </div>

        <div className="lg:col-span-6 bg-slate-900/70 border border-slate-800 rounded-xl overflow-hidden">
          <div className="px-5 py-3.5 bg-slate-900 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white">Closed-Loop Thermal &amp; Power Guard (mod_thermal_guard)</h3>
              <p className="text-[11px] font-mono text-slate-400">
                {thermalGuard ? `${thermalGuard.guard_id} · ${thermalGuard.throttle_triggers} throttles · ${thermalGuard.fault_halts} halts` : 'Loading Thermal Guard...'}
              </p>
            </div>
            <span className="text-[11px] font-mono text-sky-300 font-bold tabular-nums">
              {thermalGuard ? `${thermalGuard.telemetry_checks.toLocaleString()} checks` : '--'}
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse font-mono text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-950/60 text-slate-400 text-[11px]">
                  <th className="px-4 py-2 font-medium">Rack ID</th>
                  <th className="px-4 py-2 font-medium">Core Temp</th>
                  <th className="px-4 py-2 font-medium">Power Draw</th>
                  <th className="px-4 py-2 font-medium text-right">Guard Action</th>
                </tr>
              </thead>
              <tbody>
                {(thermalGuard?.racks || []).map((rk) => (
                  <tr key={rk.rack_id} className="border-b border-slate-800/60 hover:bg-slate-800/30">
                    <td className="px-4 py-2 text-sky-300 font-bold">Rack #{rk.rack_id}</td>
                    <td className="px-4 py-2 text-slate-200 tabular-nums">{(rk.temp_mc / 1000).toFixed(1)} °C</td>
                    <td className="px-4 py-2 text-amber-300 tabular-nums">{rk.watts.toLocaleString()} W</td>
                    <td className="px-4 py-2 text-right">
                      <span className="px-2 py-0.5 rounded text-[10px] font-semibold bg-emerald-950/70 text-emerald-400 border border-emerald-800/70">
                        {rk.action}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Phase 26: Cislunar Quantum Repeater, Photonic OS Scheduler & Verifiable AI Receipts */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-6 bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white">
                Cislunar QRepeater &amp; Photonic OS (mod_qrepeater + mod_photonic_sched)
              </h3>
              <p className="text-[11px] font-mono text-slate-400">
                {qRepeater ? `${qRepeater.broker_id} · ${qRepeater.swaps_completed.toLocaleString()} Bell swaps` : 'Loading Quantum Repeater...'}
              </p>
            </div>
            <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-fuchsia-950 text-fuchsia-300 border border-fuchsia-800">
              {photonicSched ? `${photonicSched.ticks_scheduled.toLocaleString()} Ticks` : '--'}
            </span>
          </div>

          <div className="grid grid-cols-2 gap-3 text-xs font-mono">
            <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1">
              <span className="text-slate-400 text-[11px]">Latest Entanglement Swap</span>
              <div className="text-sm font-bold text-fuchsia-300 truncate">
                {qRepeater ? `${(qRepeater.last_fidelity_bps / 100).toFixed(2)}% Fidelity` : '--'}
              </div>
              <span className="text-[10px] text-slate-500 truncate block">
                {qRepeater ? `${qRepeater.last_hop_a} <-> ${qRepeater.last_hop_b}` : ''}
              </span>
            </div>
            <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1">
              <span className="text-slate-400 text-[11px]">Photonic Kernel Jitter</span>
              <div className="text-base font-bold text-emerald-400 tabular-nums">
                {photonicSched ? `${photonicSched.last_jitter_ps} ps` : '--'}
              </div>
              <span className="text-[10px] text-slate-500">
                {photonicSched ? `Slot ${photonicSched.last_slot_ns}ns · W#${photonicSched.last_workload_id}` : ''}
              </span>
            </div>
          </div>

          <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1.5 text-xs font-mono">
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-400 shrink-0">Active Photonic Slots</span>
              <span className="text-fuchsia-300 truncate">
                {photonicSched ? photonicSched.slots.map((s) => `S${s.slot_idx}:${s.lane_name}(${s.jitter_ps}ps)`).join(' · ') : '--'}
              </span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-400 shrink-0">Latest AI Receipt SHA-256</span>
              <span className="text-emerald-300 truncate" title={verifiableAi?.latest_receipt_hex}>
                {verifiableAi?.latest_receipt_hex || '--'}
              </span>
            </div>
          </div>
        </div>

        <div className="lg:col-span-6 bg-slate-900/70 border border-slate-800 rounded-xl overflow-hidden">
          <div className="px-5 py-3.5 bg-slate-900 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white">Verifiable AI Inference Receipts (mod_verifiable_ai)</h3>
              <p className="text-[11px] font-mono text-slate-400">
                {verifiableAi ? `${verifiableAi.prover_id} · ${verifiableAi.receipts_rejected} tampered blocked` : 'Loading Verifiable AI...'}
              </p>
            </div>
            <span className="text-[11px] font-mono text-fuchsia-300 font-bold tabular-nums">
              {verifiableAi ? `${verifiableAi.receipts_issued.toLocaleString()} attested` : '--'}
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse font-mono text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-950/60 text-slate-400 text-[11px]">
                  <th className="px-4 py-2 font-medium">Seq</th>
                  <th className="px-4 py-2 font-medium">Model ID</th>
                  <th className="px-4 py-2 font-medium">Prompt Hash</th>
                  <th className="px-4 py-2 font-medium text-right">Receipt SHA-256</th>
                </tr>
              </thead>
              <tbody>
                {(verifiableAi?.receipts || []).map((rc) => (
                  <tr key={rc.seq} className="border-b border-slate-800/60 hover:bg-slate-800/30">
                    <td className="px-4 py-2 text-fuchsia-300 font-bold">#{rc.seq}</td>
                    <td className="px-4 py-2 text-slate-200">{rc.model_id}</td>
                    <td className="px-4 py-2 text-sky-300">{rc.prompt_hash}</td>
                    <td className="px-4 py-2 text-right text-emerald-300 truncate max-w-[140px]" title={rc.receipt_hex}>
                      {rc.receipt_hex.slice(0, 14)}…
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Phase 27: Autonomous Orbital Optical AI Cluster, Self-Evolving Silicon Kernel & PQC Bio Quorum */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-6 bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white">
                Orbital AI Cluster &amp; Self-Evolving Silicon (mod_orbital_cluster + mod_microcode_evolve)
              </h3>
              <p className="text-[11px] font-mono text-slate-400">
                {orbitalCluster ? `${orbitalCluster.controller_id} · ${orbitalCluster.syncs_completed.toLocaleString()} syncs` : 'Loading Orbital Cluster...'}
              </p>
            </div>
            <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-emerald-950 text-emerald-300 border border-emerald-800">
              {microcodeEvolve ? `${microcodeEvolve.generations_verified.toLocaleString()} Gens` : '--'}
            </span>
          </div>

          <div className="grid grid-cols-2 gap-3 text-xs font-mono">
            <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1">
              <span className="text-slate-400 text-[11px]">Sun-Sync Laser Goodput</span>
              <div className="text-sm font-bold text-emerald-300 tabular-nums">
                {orbitalCluster ? `${orbitalCluster.last_goodput_gbps.toLocaleString()} Gbps` : '--'}
              </div>
              <span className="text-[10px] text-slate-500 truncate block">
                {orbitalCluster ? `${orbitalCluster.last_cluster_id} · step #${orbitalCluster.last_step_id}` : ''}
              </span>
            </div>
            <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1">
              <span className="text-slate-400 text-[11px]">Silicon Microcode Timing</span>
              <div className="text-base font-bold text-sky-400 tabular-nums">
                {microcodeEvolve ? `${microcodeEvolve.last_target_ps} ps` : '--'}
              </div>
              <span className="text-[10px] text-slate-500 truncate block">
                {microcodeEvolve ? `${microcodeEvolve.last_stage_name} · ${microcodeEvolve.unsafe_rejected} rejected` : ''}
              </span>
            </div>
          </div>

          <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1.5 text-xs font-mono">
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-400 shrink-0">Active Solar AI Clusters</span>
              <span className="text-emerald-300 truncate">
                {orbitalCluster ? orbitalCluster.clusters.map((c) => `${c.cluster_id}(${c.solar_kw}kW/${c.goodput_gbps}G)`).join(' · ') : '--'}
              </span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-400 shrink-0">Latest Bitstream SHA-256</span>
              <span className="text-sky-300 truncate" title={microcodeEvolve?.last_bitstream_hex}>
                {microcodeEvolve?.last_bitstream_hex || '--'}
              </span>
            </div>
          </div>
        </div>

        <div className="lg:col-span-6 bg-slate-900/70 border border-slate-800 rounded-xl overflow-hidden">
          <div className="px-5 py-3.5 bg-slate-900 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white">PQC Biometric Hardware Root Quorum (mod_bio_quorum)</h3>
              <p className="text-[11px] font-mono text-slate-400">
                {bioQuorum ? `${bioQuorum.governor_id} · ${bioQuorum.ops_denied} denied` : 'Loading Bio Quorum...'}
              </p>
            </div>
            <span className="text-[11px] font-mono text-emerald-300 font-bold tabular-nums">
              {bioQuorum ? `${bioQuorum.ops_authorized.toLocaleString()} authorized` : '--'}
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse font-mono text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-950/60 text-slate-400 text-[11px]">
                  <th className="px-4 py-2 font-medium">Operation ID</th>
                  <th className="px-4 py-2 font-medium">Quorum Signers</th>
                  <th className="px-4 py-2 font-medium text-right">PQC Seal SHA-256</th>
                </tr>
              </thead>
              <tbody>
                {(bioQuorum?.ops || []).map((op) => (
                  <tr key={op.op_id} className="border-b border-slate-800/60 hover:bg-slate-800/30">
                    <td className="px-4 py-2 text-emerald-300 font-bold">{op.op_id}</td>
                    <td className="px-4 py-2 text-slate-200 tabular-nums">{op.signers} / 11 hardware roots</td>
                    <td className="px-4 py-2 text-right text-sky-300 truncate max-w-[160px]" title={op.seal_hex}>
                      {op.seal_hex.slice(0, 14)}…
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Phase 28: Planetary AGI Sovereign Substrate, Self-Healing Photonic Silicon & Continuous ZK Invariance */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-6 bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white">
                Planetary AGI Fabric &amp; Self-Healing Silicon (mod_agi_fabric + mod_silicon_heal)
              </h3>
              <p className="text-[11px] font-mono text-slate-400">
                {agiFabric ? `${agiFabric.fabric_id} · ${agiFabric.dispatches_completed.toLocaleString()} tensors routed` : 'Loading AGI Fabric...'}
              </p>
            </div>
            <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-amber-950 text-amber-300 border border-amber-800">
              {siliconHeal ? `${siliconHeal.recoveries_completed.toLocaleString()} Heals` : '--'}
            </span>
          </div>

          <div className="grid grid-cols-2 gap-3 text-xs font-mono">
            <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1">
              <span className="text-slate-400 text-[11px]">Latest Sovereign Corridor</span>
              <div className="text-sm font-bold text-amber-300 truncate">
                {agiFabric ? agiFabric.last_region : '--'}
              </div>
              <span className="text-[10px] text-slate-500 truncate block">
                {agiFabric ? `Tensor #${agiFabric.last_tensor_id} · ${agiFabric.boundary_blocks} blocked` : ''}
              </span>
            </div>
            <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1">
              <span className="text-slate-400 text-[11px]">Silicon Eye Margin &amp; CDR</span>
              <div className="text-base font-bold text-emerald-400 tabular-nums">
                {siliconHeal ? `${siliconHeal.last_margin_mv} mV` : '--'}
              </div>
              <span className="text-[10px] text-slate-500 truncate block">
                {siliconHeal ? `Die #${siliconHeal.last_die_id} Lane ${siliconHeal.last_lane_idx} · ${siliconHeal.last_skew_fs} fs` : ''}
              </span>
            </div>
          </div>

          <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1.5 text-xs font-mono">
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-400 shrink-0">Active Silicon Dies</span>
              <span className="text-amber-300 truncate">
                {siliconHeal ? siliconHeal.dies.map((d) => `D${d.die_id}:L${d.lane_idx}(${d.eye_margin_mv}mV/${d.skew_fs}fs)`).join(' · ') : '--'}
              </span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-400 shrink-0">Latest AGI Route SHA-256</span>
              <span className="text-emerald-300 truncate" title={agiFabric?.last_route_hex}>
                {agiFabric?.last_route_hex || '--'}
              </span>
            </div>
          </div>
        </div>

        <div className="lg:col-span-6 bg-slate-900/70 border border-slate-800 rounded-xl overflow-hidden">
          <div className="px-5 py-3.5 bg-slate-900 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white">Continuous ZK Policy Invariance Prover (mod_zk_invariance)</h3>
              <p className="text-[11px] font-mono text-slate-400">
                {zkInvariance ? `${zkInvariance.prover_id} · ${zkInvariance.drift_blocked} drift blocked` : 'Loading ZK Invariance...'}
              </p>
            </div>
            <span className="text-[11px] font-mono text-amber-300 font-bold tabular-nums">
              {zkInvariance ? `${zkInvariance.proofs_verified.toLocaleString()} proven` : '--'}
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse font-mono text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-950/60 text-slate-400 text-[11px]">
                  <th className="px-4 py-2 font-medium">Invariant Rule</th>
                  <th className="px-4 py-2 font-medium">Epoch</th>
                  <th className="px-4 py-2 font-medium text-right">QED Proof SHA-256</th>
                </tr>
              </thead>
              <tbody>
                {(zkInvariance?.proofs || []).map((pr) => (
                  <tr key={pr.invariant_id} className="border-b border-slate-800/60 hover:bg-slate-800/30">
                    <td className="px-4 py-2 text-amber-300 font-bold">{pr.invariant_id}</td>
                    <td className="px-4 py-2 text-slate-200 tabular-nums">Epoch #{pr.epoch_id}</td>
                    <td className="px-4 py-2 text-right text-emerald-300 truncate max-w-[160px]" title={pr.proof_hex}>
                      {pr.proof_hex.slice(0, 14)}…
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Phase 29 Telemetry Row: Cryo Switch & Lagrange Relay | CHERI/MTE Capability Tagging */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
          <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <Cpu className="w-4 h-4 text-cyan-400" />
                <span>Cryo Optical Switch &amp; Lagrange Relay</span>
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                {cryoSwitch?.controller_id || 'SHE-CRYO-OPTICAL-SWITCH-V1'} · {lagrangeRelay?.scheduler_id || 'SHE-LAGRANGE-OPTICAL-RELAY-V1'}
              </p>
            </div>
            <span className="text-xs font-mono text-cyan-300 bg-cyan-950/60 border border-cyan-800/60 px-2 py-0.5 rounded">
              {cryoSwitch?.switches_completed ?? 0} routes / {lagrangeRelay?.frames_relayed ?? 0} frames
            </span>
          </div>
          <div className="p-4 space-y-3 text-xs font-mono">
            <div className="grid grid-cols-3 gap-2 text-center">
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">Cryo Margin</div>
                <div className="text-cyan-300 font-bold tabular-nums">{cryoSwitch?.last_kelvin_mk ?? 0} mK</div>
              </div>
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">Optical BW</div>
                <div className="text-emerald-300 font-bold tabular-nums">{cryoSwitch?.last_bw_gbps ?? 0} Gbps</div>
              </div>
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">Thermal Rejects</div>
                <div className="text-amber-300 font-bold tabular-nums">{cryoSwitch?.thermal_rejections ?? 0}</div>
              </div>
            </div>
            <div className="space-y-1.5">
              {(lagrangeRelay?.stations || []).map((st) => (
                <div
                  key={st.station_id}
                  className="flex items-center justify-between px-3 py-1.5 rounded bg-slate-950/50 border border-slate-800/70"
                >
                  <span className="text-cyan-300 font-semibold">{st.station_id}</span>
                  <span className="text-slate-300 tabular-nums">
                    F#{st.frame_id} · {st.link_snr_db} dB
                  </span>
                  <span className="text-emerald-300 truncate max-w-[130px]" title={st.seal_hex}>
                    {st.seal_hex.slice(0, 12)}…
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
          <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-sky-400" />
                <span>CHERI/MTE Capability Tagging Engine</span>
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                {cheriMte?.engine_id || 'SHE-PQC-CHERI-MTE-V1'} · Trapped: {cheriMte?.bounds_trapped ?? 0}
              </p>
            </div>
            <span className="text-xs font-mono text-sky-300 bg-sky-950/60 border border-sky-800/60 px-2 py-0.5 rounded">
              {cheriMte?.caps_sealed ?? 0} caps sealed
            </span>
          </div>
          <div className="overflow-x-auto flex-1">
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 text-[11px] uppercase bg-slate-950/40">
                  <th className="px-4 py-2">Region Tag</th>
                  <th className="px-4 py-2">Base / Len</th>
                  <th className="px-4 py-2 text-right">Capability Seal</th>
                </tr>
              </thead>
              <tbody>
                {(cheriMte?.caps || []).map((cap) => (
                  <tr key={cap.region_tag} className="border-b border-slate-800/60 hover:bg-slate-800/30">
                    <td className="px-4 py-2 text-sky-300 font-bold">{cap.region_tag}</td>
                    <td className="px-4 py-2 text-slate-200 tabular-nums">
                      0x{cap.base_addr.toString(16)} / {formatBytes(cap.cap_len)}
                    </td>
                    <td className="px-4 py-2 text-right text-emerald-300 truncate max-w-[160px]" title={cap.cap_hex}>
                      {cap.cap_hex.slice(0, 14)}…
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Phase 30 Telemetry Row: Dyson Swarm Beam & Neutrino TMR Ledger | RTL-to-C11 Formal Equivalence */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
          <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <Network className="w-4 h-4 text-indigo-400" />
                <span>Dyson Swarm Beam &amp; Neutrino TMR Ledger</span>
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                {swarmBeam?.controller_id || 'SHE-DYSON-SWARM-BEAM-V1'} · {neutrinoLedger?.ledger_id || 'SHE-TMR-NEUTRINO-LEDGER-V1'}
              </p>
            </div>
            <span className="text-xs font-mono text-indigo-300 bg-indigo-950/60 border border-indigo-800/60 px-2 py-0.5 rounded">
              {swarmBeam?.beams_steered ?? 0} beams / {neutrinoLedger?.commits_verified ?? 0} TMR
            </span>
          </div>
          <div className="p-4 space-y-3 text-xs font-mono">
            <div className="grid grid-cols-3 gap-2 text-center">
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">Heliopause BW</div>
                <div className="text-indigo-300 font-bold tabular-nums">
                  {((swarmBeam?.last_bw_bps ?? 0) / 1e12).toFixed(1)} Tbps
                </div>
              </div>
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">Distance</div>
                <div className="text-emerald-300 font-bold tabular-nums">{swarmBeam?.last_au_millidist ?? 0} mAU</div>
              </div>
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">SEU Corrected</div>
                <div className="text-amber-300 font-bold tabular-nums">{neutrinoLedger?.seu_corrected ?? 0}</div>
              </div>
            </div>
            <div className="space-y-1.5">
              {(neutrinoLedger?.shards || []).map((sh) => (
                <div
                  key={sh.shard_id}
                  className="flex items-center justify-between px-3 py-1.5 rounded bg-slate-950/50 border border-slate-800/70"
                >
                  <span className="text-indigo-300 font-semibold">{sh.shard_id}</span>
                  <span className="text-slate-300 tabular-nums">
                    S#{sh.seq_id} · {sh.tmr_votes}/3 TMR
                  </span>
                  <span className="text-emerald-300 truncate max-w-[130px]" title={sh.hash_hex}>
                    {sh.hash_hex.slice(0, 12)}…
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
          <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                <span>RTL-to-C11 Formal Equivalence Engine</span>
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                {rtlEquiv?.verifier_id || 'SHE-RTL-C11-EQUIV-V1'} · Trapped: {rtlEquiv?.mismatches_trapped ?? 0}
              </p>
            </div>
            <span className="text-xs font-mono text-emerald-300 bg-emerald-950/60 border border-emerald-800/60 px-2 py-0.5 rounded">
              {rtlEquiv?.proofs_passed ?? 0} QED proved
            </span>
          </div>
          <div className="overflow-x-auto flex-1">
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 text-[11px] uppercase bg-slate-950/40">
                  <th className="px-4 py-2">Silicon Unit</th>
                  <th className="px-4 py-2">Cycle / Gates</th>
                  <th className="px-4 py-2 text-right">Equiv Digest</th>
                </tr>
              </thead>
              <tbody>
                {(rtlEquiv?.units || []).map((u) => (
                  <tr key={u.unit_id} className="border-b border-slate-800/60 hover:bg-slate-800/30">
                    <td className="px-4 py-2 text-emerald-300 font-bold">{u.unit_id}</td>
                    <td className="px-4 py-2 text-slate-200 tabular-nums">
                      C#{u.cycle_id} · {(u.gate_count / 1000).toFixed(1)}k
                    </td>
                    <td className="px-4 py-2 text-right text-sky-300 truncate max-w-[160px]" title={u.digest_hex}>
                      {u.digest_hex.slice(0, 14)}…
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Phase 31 Telemetry Row: Oort Lens & Adiabatic Gate | Micro-Hypervisor Coq/SMT Synthesis */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
          <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <Zap className="w-4 h-4 text-violet-400" />
                <span>Oort Grav-Lens &amp; Adiabatic Logic Governor</span>
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                {oortLens?.tracker_id || 'SHE-OORT-GRAV-LENS-V1'} · {adiabaticGate?.governor_id || 'SHE-ADIABATIC-GATE-GOV-V1'}
              </p>
            </div>
            <span className="text-xs font-mono text-violet-300 bg-violet-950/60 border border-violet-800/60 px-2 py-0.5 rounded">
              {oortLens?.alignments_locked ?? 0} locks / {adiabaticGate?.budgets_enforced ?? 0} rails
            </span>
          </div>
          <div className="p-4 space-y-3 text-xs font-mono">
            <div className="grid grid-cols-3 gap-2 text-center">
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">Oort SNR</div>
                <div className="text-violet-300 font-bold tabular-nums">{oortLens?.last_snr_db ?? 0} dB</div>
              </div>
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">Adiabatic Ops</div>
                <div className="text-emerald-300 font-bold tabular-nums">
                  {((adiabaticGate?.last_ops_budget ?? 0) / 1e9).toFixed(0)} Gops
                </div>
              </div>
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">Power Floor</div>
                <div className="text-amber-300 font-bold tabular-nums">{adiabaticGate?.last_pj_budget ?? 0} pJ</div>
              </div>
            </div>
            <div className="space-y-1.5">
              {(oortLens?.beacons || []).map((b) => (
                <div
                  key={b.beacon_id}
                  className="flex items-center justify-between px-3 py-1.5 rounded bg-slate-950/50 border border-slate-800/70"
                >
                  <span className="text-violet-300 font-semibold">{b.beacon_id}</span>
                  <span className="text-slate-300 tabular-nums">
                    {b.arcsec_offset}&quot; · {b.snr_db} dB
                  </span>
                  <span className="text-emerald-300 text-[11px]">{b.state}</span>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
          <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-fuchsia-400" />
                <span>Micro-Hypervisor Coq/SMT Synthesis</span>
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                {microHv?.synth_id || 'SHE-MICRO-HV-SYNTH-V1'} · Unsound Rejected: {microHv?.unsound_rejected ?? 0}
              </p>
            </div>
            <span className="text-xs font-mono text-fuchsia-300 bg-fuchsia-950/60 border border-fuchsia-800/60 px-2 py-0.5 rounded">
              {microHv?.capsules_proved ?? 0} proved
            </span>
          </div>
          <div className="overflow-x-auto flex-1">
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 text-[11px] uppercase bg-slate-950/40">
                  <th className="px-4 py-2">Capsule Domain</th>
                  <th className="px-4 py-2">Lemma / Depth</th>
                  <th className="px-4 py-2 text-right">Coq Proof</th>
                </tr>
              </thead>
              <tbody>
                {(microHv?.capsules || []).map((cp) => (
                  <tr key={cp.domain_id} className="border-b border-slate-800/60 hover:bg-slate-800/30">
                    <td className="px-4 py-2 text-fuchsia-300 font-bold">{cp.domain_id}</td>
                    <td className="px-4 py-2 text-slate-200 tabular-nums">
                      L#{cp.lemma_id} · d={cp.proof_depth}
                    </td>
                    <td className="px-4 py-2 text-right text-emerald-300 truncate max-w-[160px]" title={cp.proof_hex}>
                      {cp.proof_hex.slice(0, 14)}…
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Phase 32 Telemetry Row: Pulsar Clock & Vacuum TDM | Light-Cone Causal Replication Ledger */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
          <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <Sparkles className="w-4 h-4 text-emerald-400" />
                <span>Pulsar Barycentric Clock &amp; Vacuum TDM</span>
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                {pulsarClock?.tracker_id || 'SHE-PULSAR-CLOCK-SYNC-V1'} · {vacuumTdm?.arbiter_id || 'SHE-VACUUM-TDM-ARBITER-V1'}
              </p>
            </div>
            <span className="text-xs font-mono text-emerald-300 bg-emerald-950/60 border border-emerald-800/60 px-2 py-0.5 rounded">
              {pulsarClock?.syncs_locked ?? 0} syncs / {vacuumTdm?.slots_allocated ?? 0} slots
            </span>
          </div>
          <div className="p-4 space-y-3 text-xs font-mono">
            <div className="grid grid-cols-3 gap-2 text-center">
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">Timing Jitter</div>
                <div className="text-emerald-300 font-bold tabular-nums">{pulsarClock?.last_jitter_as ?? 0} as</div>
              </div>
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">TDM Capacity</div>
                <div className="text-cyan-300 font-bold tabular-nums">
                  {((vacuumTdm?.last_slots_hz ?? 0) / 1e12).toFixed(0)} THz
                </div>
              </div>
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">Vacuum Squeeze</div>
                <div className="text-amber-300 font-bold tabular-nums">{vacuumTdm?.last_squeeze_db ?? 0} dB</div>
              </div>
            </div>
            <div className="space-y-1.5">
              {(pulsarClock?.clocks || []).map((c) => (
                <div
                  key={c.pulsar_id}
                  className="flex items-center justify-between px-3 py-1.5 rounded bg-slate-950/50 border border-slate-800/70"
                >
                  <span className="text-emerald-300 font-semibold">{c.pulsar_id}</span>
                  <span className="text-slate-300 tabular-nums">
                    MJD {c.mjd_ticks} · {c.jitter_as} as
                  </span>
                  <span className="text-cyan-300 text-[11px]">{c.state}</span>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
          <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-cyan-400" />
                <span>Light-Cone Causal Replication Ledger</span>
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                {causalCone?.ledger_id || 'SHE-CAUSAL-CONE-LEDGER-V1'} · Acausal Blocked: {causalCone?.acausal_rejected ?? 0}
              </p>
            </div>
            <span className="text-xs font-mono text-cyan-300 bg-cyan-950/60 border border-cyan-800/60 px-2 py-0.5 rounded">
              {causalCone?.commits_sealed ?? 0} sealed
            </span>
          </div>
          <div className="overflow-x-auto flex-1">
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 text-[11px] uppercase bg-slate-950/40">
                  <th className="px-4 py-2">Epoch ID</th>
                  <th className="px-4 py-2">Causal Seq / Hops</th>
                  <th className="px-4 py-2 text-right">Light-Cone Seal</th>
                </tr>
              </thead>
              <tbody>
                {(causalCone?.epochs || []).map((ep) => (
                  <tr key={ep.epoch_id} className="border-b border-slate-800/60 hover:bg-slate-800/30">
                    <td className="px-4 py-2 text-cyan-300 font-bold">{ep.epoch_id}</td>
                    <td className="px-4 py-2 text-slate-200 tabular-nums">
                      S#{ep.causal_seq} · {ep.cone_hops} hops
                    </td>
                    <td className="px-4 py-2 text-right text-emerald-300 truncate max-w-[160px]" title={ep.seal_hex}>
                      {ep.seal_hex.slice(0, 14)}…
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Phase 33 Telemetry Row: Anyon Braid & Holographic Mirror | Continuous Lean4/SMT Theorem Prover */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
          <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <Layers className="w-4 h-4 text-cyan-400" />
                <span>Anyon Topological Braid &amp; Holographic Mirror</span>
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                {anyonBraid?.braider_id || 'SHE-ANYON-BRAID-V1'} · {holoMirror?.controller_id || 'SHE-HOLO-BULK-MIRROR-V1'}
              </p>
            </div>
            <span className="text-xs font-mono text-cyan-300 bg-cyan-950/60 border border-cyan-800/60 px-2 py-0.5 rounded">
              {anyonBraid?.braids_sealed ?? 0} braids / {holoMirror?.mirrors_synced ?? 0} duals
            </span>
          </div>
          <div className="p-4 space-y-3 text-xs font-mono">
            <div className="grid grid-cols-3 gap-2 text-center">
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">Topo Charge</div>
                <div className="text-cyan-300 font-bold tabular-nums">q={anyonBraid?.last_charge ?? 0}</div>
              </div>
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">Bulk Addr</div>
                <div className="text-emerald-300 font-bold tabular-nums">{holoMirror?.last_bulk_addr || '0x90100000'}</div>
              </div>
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">Decohere Traps</div>
                <div className="text-amber-300 font-bold tabular-nums">{anyonBraid?.decoherence_traps ?? 0}</div>
              </div>
            </div>
            <div className="space-y-1.5">
              {(holoMirror?.boundaries || []).map((bd) => (
                <div
                  key={bd.boundary_id}
                  className="flex items-center justify-between px-3 py-1.5 rounded bg-slate-950/50 border border-slate-800/70"
                >
                  <span className="text-cyan-300 font-semibold">{bd.boundary_id}</span>
                  <span className="text-slate-300 tabular-nums">
                    {bd.entropy_bits} bits · {bd.bulk_addr}
                  </span>
                  <span className="text-emerald-300 text-[11px]">{bd.state}</span>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
          <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-emerald-400" />
                <span>Continuous Lean4/SMT Multi-Parsec Prover</span>
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                {leanProver?.prover_id || 'SHE-LEAN4-SMT-PROVER-V1'} · Unsound Blocked: {leanProver?.unsound_blocked ?? 0}
              </p>
            </div>
            <span className="text-xs font-mono text-emerald-300 bg-emerald-950/60 border border-emerald-800/60 px-2 py-0.5 rounded">
              {leanProver?.theorems_proved ?? 0} proved
            </span>
          </div>
          <div className="overflow-x-auto flex-1">
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 text-[11px] uppercase bg-slate-950/40">
                  <th className="px-4 py-2">Theorem ID</th>
                  <th className="px-4 py-2">Steps / Axioms</th>
                  <th className="px-4 py-2 text-right">Lean4 Cert</th>
                </tr>
              </thead>
              <tbody>
                {(leanProver?.theorems || []).map((th) => (
                  <tr key={th.theorem_id} className="border-b border-slate-800/60 hover:bg-slate-800/30">
                    <td className="px-4 py-2 text-emerald-300 font-bold">{th.theorem_id}</td>
                    <td className="px-4 py-2 text-slate-200 tabular-nums">
                      #{th.proof_steps} · ax={th.axioms_used}
                    </td>
                    <td className="px-4 py-2 text-right text-cyan-300 truncate max-w-[160px]" title={th.cert_hex}>
                      {th.cert_hex.slice(0, 14)}…
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Phase 34 Telemetry Row: Floquet QEC & Kramers Shaper | HoTT Univalent Equivalence Prover */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
          <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <Sparkles className="w-4 h-4 text-fuchsia-400" />
                <span>Floquet Honeycomb QEC &amp; Kramers Shaper</span>
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                {floquetQec?.controller_id || 'SHE-FLOQUET-QEC-V1'} · {kramersShaper?.shaper_id || 'SHE-KRAMERS-OPT-SHAPER-V1'}
              </p>
            </div>
            <span className="text-xs font-mono text-fuchsia-300 bg-fuchsia-950/60 border border-fuchsia-800/60 px-2 py-0.5 rounded">
              {floquetQec?.rounds_stabilized ?? 0} rounds / {kramersShaper?.waves_shaped ?? 0} waves
            </span>
          </div>
          <div className="p-4 space-y-3 text-xs font-mono">
            <div className="grid grid-cols-3 gap-2 text-center">
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">QEC Threshold</div>
                <div className="text-fuchsia-300 font-bold tabular-nums">
                  {((floquetQec?.last_threshold_bps ?? 0) / 100).toFixed(2)}%
                </div>
              </div>
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">Shaped Band BW</div>
                <div className="text-emerald-300 font-bold tabular-nums">{kramersShaper?.last_bw_thz ?? 0} THz</div>
              </div>
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">Syndrome Traps</div>
                <div className="text-amber-300 font-bold tabular-nums">{floquetQec?.syndrome_traps ?? 0}</div>
              </div>
            </div>
            <div className="space-y-1.5">
              {(floquetQec?.lattices || []).map((lt) => (
                <div
                  key={lt.lattice_id}
                  className="flex items-center justify-between px-3 py-1.5 rounded bg-slate-950/50 border border-slate-800/70"
                >
                  <span className="text-fuchsia-300 font-semibold">{lt.lattice_id}</span>
                  <span className="text-slate-300 tabular-nums">
                    R#{lt.round_id} · {(lt.threshold_bps / 100).toFixed(2)}%
                  </span>
                  <span className="text-emerald-300 text-[11px]">{lt.state}</span>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
          <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-emerald-400" />
                <span>HoTT Univalent Equivalence Kernel</span>
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                {hottKernel?.prover_id || 'SHE-HOTT-UNIVALENT-V1'} · Incoherent Blocked: {hottKernel?.incoherent_blocked ?? 0}
              </p>
            </div>
            <span className="text-xs font-mono text-emerald-300 bg-emerald-950/60 border border-emerald-800/60 px-2 py-0.5 rounded">
              {hottKernel?.paths_proved ?? 0} proved
            </span>
          </div>
          <div className="overflow-x-auto flex-1">
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 text-[11px] uppercase bg-slate-950/40">
                  <th className="px-4 py-2">HoTT Path ID</th>
                  <th className="px-4 py-2">Transport / Type U</th>
                  <th className="px-4 py-2 text-right">Univalence Seal</th>
                </tr>
              </thead>
              <tbody>
                {(hottKernel?.paths || []).map((hp) => (
                  <tr key={hp.path_id} className="border-b border-slate-800/60 hover:bg-slate-800/30">
                    <td className="px-4 py-2 text-emerald-300 font-bold">{hp.path_id}</td>
                    <td className="px-4 py-2 text-slate-200 tabular-nums">
                      T#{hp.transport_id} · U_{hp.universe_level}
                    </td>
                    <td className="px-4 py-2 text-right text-fuchsia-300 truncate max-w-[160px]" title={hp.equiv_hex}>
                      {hp.equiv_hex.slice(0, 14)}…
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Phase 35 Telemetry Row: Yang-Mills Flux-Tube & Casimir Switch | Grothendieck Topos Sheaf Consensus */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
          <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <Sparkles className="w-4 h-4 text-teal-400" />
                <span>Yang-Mills Flux-Tube &amp; Casimir Cavity Switch</span>
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                {yangMills?.router_id || 'SHE-YANG-MILLS-ROUTER-V1'} · {casimirSwitch?.switch_id || 'SHE-CASIMIR-CAVITY-V1'}
              </p>
            </div>
            <span className="text-xs font-mono text-teal-300 bg-teal-950/60 border border-teal-800/60 px-2 py-0.5 rounded">
              {yangMills?.flux_confined ?? 0} confined / {casimirSwitch?.actuations_total ?? 0} switch
            </span>
          </div>
          <div className="p-4 space-y-3 text-xs font-mono">
            <div className="grid grid-cols-3 gap-2 text-center">
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">SU(N) Flux BW</div>
                <div className="text-teal-300 font-bold tabular-nums">{yangMills?.last_bw_gbps ?? 0} Gbps</div>
              </div>
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">Casimir Switch</div>
                <div className="text-emerald-300 font-bold tabular-nums">{casimirSwitch?.last_switch_ps ?? 0} ps</div>
              </div>
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">Gauge Traps</div>
                <div className="text-amber-300 font-bold tabular-nums">{yangMills?.gauge_violations ?? 0}</div>
              </div>
            </div>
            <div className="space-y-1.5">
              {(yangMills?.fluxes || []).map((fx) => (
                <div
                  key={fx.flux_id}
                  className="flex items-center justify-between px-3 py-1.5 rounded bg-slate-950/50 border border-slate-800/70"
                >
                  <span className="text-teal-300 font-semibold">{fx.flux_id}</span>
                  <span className="text-slate-300 tabular-nums">
                    SU({fx.gauge_rank}) · {fx.bw_gbps} Gbps
                  </span>
                  <span className="text-emerald-300 text-[11px]">{fx.state}</span>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
          <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-emerald-400" />
                <span>Grothendieck Topos Sheaf Consensus</span>
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                {toposLedger?.consensus_id || 'SHE-TOPOS-SHEAF-V1'} · Obstructions Blocked: {toposLedger?.obstruction_traps ?? 0}
              </p>
            </div>
            <span className="text-xs font-mono text-emerald-300 bg-emerald-950/60 border border-emerald-800/60 px-2 py-0.5 rounded">
              {toposLedger?.sheaves_glued ?? 0} glued
            </span>
          </div>
          <div className="overflow-x-auto flex-1">
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 text-[11px] uppercase bg-slate-950/40">
                  <th className="px-4 py-2">Topos Site ID</th>
                  <th className="px-4 py-2">Epoch / Sections</th>
                  <th className="px-4 py-2 text-right">Sheaf Digest</th>
                </tr>
              </thead>
              <tbody>
                {(toposLedger?.sites || []).map((st) => (
                  <tr key={st.site_id} className="border-b border-slate-800/60 hover:bg-slate-800/30">
                    <td className="px-4 py-2 text-emerald-300 font-bold">{st.site_id}</td>
                    <td className="px-4 py-2 text-slate-200 tabular-nums">
                      E#{st.cohomology_epoch} · H^{st.sheaf_sections}
                    </td>
                    <td className="px-4 py-2 text-right text-teal-300 truncate max-w-[160px]" title={st.digest_hex}>
                      {st.digest_hex.slice(0, 14)}…
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Phase 36 Telemetry Row: Levin-Wen String-Net & Bekenstein Buffer | Inductive Omega Prover */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
          <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <Sparkles className="w-4 h-4 text-cyan-400" />
                <span>Levin-Wen String-Net &amp; Bekenstein Buffer</span>
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                {stringNet?.fabric_id || 'SHE-STRING-NET-V1'} · {bekensteinBuf?.buffer_id || 'SHE-BEKENSTEIN-BUF-V1'}
              </p>
            </div>
            <span className="text-xs font-mono text-cyan-300 bg-cyan-950/60 border border-cyan-800/60 px-2 py-0.5 rounded">
              {stringNet?.fusions_completed ?? 0} fused / {bekensteinBuf?.absorptions_total ?? 0} absorb
            </span>
          </div>
          <div className="p-4 space-y-3 text-xs font-mono">
            <div className="grid grid-cols-3 gap-2 text-center">
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">String-Net BW</div>
                <div className="text-cyan-300 font-bold tabular-nums">
                  {((stringNet?.last_bps ?? 0) / 1e12).toFixed(1)} Tbps
                </div>
              </div>
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">Horizon Pkts</div>
                <div className="text-emerald-300 font-bold tabular-nums">
                  {((bekensteinBuf?.last_retained_pkts ?? 0) / 1e6).toFixed(2)}M
                </div>
              </div>
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">Braid Faults</div>
                <div className="text-amber-300 font-bold tabular-nums">{stringNet?.braid_faults ?? 0}</div>
              </div>
            </div>
            <div className="space-y-1.5">
              {(stringNet?.strands || []).map((sn) => (
                <div
                  key={sn.strand_id}
                  className="flex items-center justify-between px-3 py-1.5 rounded bg-slate-950/50 border border-slate-800/70"
                >
                  <span className="text-cyan-300 font-semibold">{sn.strand_id}</span>
                  <span className="text-slate-300 tabular-nums">
                    R={sn.fusion_rank} · {(sn.bandwidth_bps / 1e12).toFixed(1)} Tbps
                  </span>
                  <span className="text-emerald-300 text-[11px]">{sn.state}</span>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
          <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-emerald-400" />
                <span>Inductive Omega Fixed-Point Prover</span>
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                {omegaProver?.prover_id || 'SHE-OMEGA-INDUCT-V1'} · Paradox Traps: {omegaProver?.paradox_traps ?? 0}
              </p>
            </div>
            <span className="text-xs font-mono text-emerald-300 bg-emerald-950/60 border border-emerald-800/60 px-2 py-0.5 rounded">
              {omegaProver?.proofs_fixed ?? 0} fixed
            </span>
          </div>
          <div className="overflow-x-auto flex-1">
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 text-[11px] uppercase bg-slate-950/40">
                  <th className="px-4 py-2">Omega Axiom ID</th>
                  <th className="px-4 py-2">Ordinal / Depth</th>
                  <th className="px-4 py-2 text-right">Fixed-Point Cert</th>
                </tr>
              </thead>
              <tbody>
                {(omegaProver?.axioms || []).map((ax) => (
                  <tr key={ax.axiom_id} className="border-b border-slate-800/60 hover:bg-slate-800/30">
                    <td className="px-4 py-2 text-emerald-300 font-bold">{ax.axiom_id}</td>
                    <td className="px-4 py-2 text-slate-200 tabular-nums">
                      ω#{ax.ord_epoch} · d={ax.fixed_depth}
                    </td>
                    <td className="px-4 py-2 text-right text-cyan-300 truncate max-w-[160px]" title={ax.cert_hex}>
                      {ax.cert_hex.slice(0, 14)}…
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Phase 37 Telemetry Row: MERA Tensor Router & Schwinger Vacuum Amplifier | Martin-Löf Type Kernel */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
          <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <Sparkles className="w-4 h-4 text-amber-400" />
                <span>MERA Tensor Router &amp; Schwinger Vacuum Amp</span>
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                {meraRouter?.fabric_id || 'SHE-MERA-TENSOR-V1'} · {schwingerAmp?.matrix_id || 'SHE-SCHWINGER-AMP-V1'}
              </p>
            </div>
            <span className="text-xs font-mono text-amber-300 bg-amber-950/60 border border-amber-800/60 px-2 py-0.5 rounded">
              {meraRouter?.renorm_steps_total ?? 0} renorm / {schwingerAmp?.amplifications_total ?? 0} amp
            </span>
          </div>
          <div className="p-4 space-y-3 text-xs font-mono">
            <div className="grid grid-cols-3 gap-2 text-center">
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">MERA Throughput</div>
                <div className="text-amber-300 font-bold tabular-nums">
                  {((meraRouter?.last_gbps ?? 0) / 1000).toFixed(1)} Tbps
                </div>
              </div>
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">Schwinger Gain</div>
                <div className="text-emerald-300 font-bold tabular-nums">
                  {((schwingerAmp?.last_gain_mbps ?? 0) / 1e6).toFixed(2)} Tbps
                </div>
              </div>
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">Tensor Faults</div>
                <div className="text-cyan-300 font-bold tabular-nums">{meraRouter?.entanglement_faults ?? 0}</div>
              </div>
            </div>
            <div className="space-y-1.5">
              {(meraRouter?.tensors || []).map((tn) => (
                <div
                  key={tn.tensor_id}
                  className="flex items-center justify-between px-3 py-1.5 rounded bg-slate-950/50 border border-slate-800/70"
                >
                  <span className="text-amber-300 font-semibold">{tn.tensor_id}</span>
                  <span className="text-slate-300 tabular-nums">
                    D={tn.scale_depth} · {(tn.throughput_gbps / 1000).toFixed(1)} Tbps
                  </span>
                  <span className="text-emerald-300 text-[11px]">{tn.state}</span>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
          <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-emerald-400" />
                <span>Constructive Martin-Löf Type Kernel</span>
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                {martinLofKernel?.prover_id || 'SHE-MARTINLOF-TT-V1'} · Universe Traps: {martinLofKernel?.universe_violations ?? 0}
              </p>
            </div>
            <span className="text-xs font-mono text-emerald-300 bg-emerald-950/60 border border-emerald-800/60 px-2 py-0.5 rounded">
              {martinLofKernel?.terms_checked ?? 0} checked
            </span>
          </div>
          <div className="overflow-x-auto flex-1">
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 text-[11px] uppercase bg-slate-950/40">
                  <th className="px-4 py-2">Dependent Term ID</th>
                  <th className="px-4 py-2">Epoch / Univ</th>
                  <th className="px-4 py-2 text-right">Type Proof</th>
                </tr>
              </thead>
              <tbody>
                {(martinLofKernel?.judgments || []).map((jg) => (
                  <tr key={jg.term_id} className="border-b border-slate-800/60 hover:bg-slate-800/30">
                    <td className="px-4 py-2 text-emerald-300 font-bold">{jg.term_id}</td>
                    <td className="px-4 py-2 text-slate-200 tabular-nums">
                      U#{jg.univ_epoch} · 𝒰_{jg.universe_level}
                    </td>
                    <td className="px-4 py-2 text-right text-amber-300 truncate max-w-[160px]" title={jg.proof_hex}>
                      {jg.proof_hex.slice(0, 14)}…
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Phase 38 Telemetry Row: TQFT Cobordism & Symplectic Noether | Cubical Modal Prover */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
          <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <Sparkles className="w-4 h-4 text-violet-400" />
                <span>TQFT Cobordism &amp; Symplectic Noether Router</span>
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                {tqftCobordism?.fabric_id || 'SHE-TQFT-COBORDISM-V1'} · {symplecticNoether?.router_id || 'SHE-SYMPLECTIC-NOETHER-V1'}
              </p>
            </div>
            <span className="text-xs font-mono text-violet-300 bg-violet-950/60 border border-violet-800/60 px-2 py-0.5 rounded">
              {tqftCobordism?.gluings_completed ?? 0} glued / {symplecticNoether?.cycles_conserved ?? 0} cons
            </span>
          </div>
          <div className="p-4 space-y-3 text-xs font-mono">
            <div className="grid grid-cols-3 gap-2 text-center">
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">TQFT Throughput</div>
                <div className="text-violet-300 font-bold tabular-nums">
                  {((tqftCobordism?.last_gbps ?? 0) / 1000).toFixed(1)} Tbps
                </div>
              </div>
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">Noether Flux</div>
                <div className="text-emerald-300 font-bold tabular-nums">
                  {((symplecticNoether?.last_invariant_kbps ?? 0) / 1e9).toFixed(2)} Tbps
                </div>
              </div>
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">Cobordism Tears</div>
                <div className="text-amber-300 font-bold tabular-nums">{tqftCobordism?.cobordism_tears ?? 0}</div>
              </div>
            </div>
            <div className="space-y-1.5">
              {(tqftCobordism?.manifolds || []).map((mf) => (
                <div
                  key={mf.manifold_id}
                  className="flex items-center justify-between px-3 py-1.5 rounded bg-slate-950/50 border border-slate-800/70"
                >
                  <span className="text-violet-300 font-semibold">{mf.manifold_id}</span>
                  <span className="text-slate-300 tabular-nums">
                    g={mf.genus} · {(mf.throughput_gbps / 1000).toFixed(1)} Tbps
                  </span>
                  <span className="text-emerald-300 text-[11px]">{mf.state}</span>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
          <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-emerald-400" />
                <span>Modal HoTT Cubical Coherence Prover</span>
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                {cubicalModal?.prover_id || 'SHE-CUBICAL-MODAL-V1'} · Modality Faults: {cubicalModal?.modality_faults ?? 0}
              </p>
            </div>
            <span className="text-xs font-mono text-emerald-300 bg-emerald-950/60 border border-emerald-800/60 px-2 py-0.5 rounded">
              {cubicalModal?.coherences_proved ?? 0} proved
            </span>
          </div>
          <div className="overflow-x-auto flex-1">
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 text-[11px] uppercase bg-slate-950/40">
                  <th className="px-4 py-2">Modal Kan Term</th>
                  <th className="px-4 py-2">Epoch / Kan Dim</th>
                  <th className="px-4 py-2 text-right">Coherence Proof</th>
                </tr>
              </thead>
              <tbody>
                {(cubicalModal?.modalities || []).map((md) => (
                  <tr key={md.modality_id} className="border-b border-slate-800/60 hover:bg-slate-800/30">
                    <td className="px-4 py-2 text-emerald-300 font-bold">{md.modality_id}</td>
                    <td className="px-4 py-2 text-slate-200 tabular-nums">
                      E#{md.epoch} · □^{md.kan_dim}
                    </td>
                    <td className="px-4 py-2 text-right text-violet-300 truncate max-w-[160px]" title={md.proof_hex}>
                      {md.proof_hex.slice(0, 14)}…
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Phase 39 Telemetry Row: Segal-Space & Landauer Zero-Joule | Guarded Bisimulation */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
          <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <Sparkles className="w-4 h-4 text-rose-400" />
                <span>Segal-Space ∞-Groupoid &amp; Landauer Array</span>
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                {segalSpace?.fabric_id || 'SHE-SEGAL-GROUPOID-V1'} · {landauerBuf?.array_id || 'SHE-LANDAUER-REV-V1'}
              </p>
            </div>
            <span className="text-xs font-mono text-rose-300 bg-rose-950/60 border border-rose-800/60 px-2 py-0.5 rounded">
              {segalSpace?.simplices_routed ?? 0} simp / {landauerBuf?.reversible_ops ?? 0} rev
            </span>
          </div>
          <div className="p-4 space-y-3 text-xs font-mono">
            <div className="grid grid-cols-3 gap-2 text-center">
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">Segal Throughput</div>
                <div className="text-rose-300 font-bold tabular-nums">
                  {((segalSpace?.last_gbps ?? 0) / 1000).toFixed(1)} Tbps
                </div>
              </div>
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">Ballistic Rate</div>
                <div className="text-emerald-300 font-bold tabular-nums">
                  {((landauerBuf?.last_ballistic_mpps ?? 0) / 1000).toFixed(2)} Bpps
                </div>
              </div>
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">Horn Faults</div>
                <div className="text-amber-300 font-bold tabular-nums">{segalSpace?.horn_filler_faults ?? 0}</div>
              </div>
            </div>
            <div className="space-y-1.5">
              {(segalSpace?.groupoids || []).map((gp) => (
                <div
                  key={gp.groupoid_id}
                  className="flex items-center justify-between px-3 py-1.5 rounded bg-slate-950/50 border border-slate-800/70"
                >
                  <span className="text-rose-300 font-semibold">{gp.groupoid_id}</span>
                  <span className="text-slate-300 tabular-nums">
                    Δ^{gp.simplex_dim} · {(gp.throughput_gbps / 1000).toFixed(1)} Tbps
                  </span>
                  <span className="text-emerald-300 text-[11px]">{gp.state}</span>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
          <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-emerald-400" />
                <span>Coinductive Guarded Bisimulation Verifier</span>
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                {bisimGuard?.verifier_id || 'SHE-BISIM-GUARD-V1'} · Guard Traps: {bisimGuard?.guard_violations ?? 0}
              </p>
            </div>
            <span className="text-xs font-mono text-emerald-300 bg-emerald-950/60 border border-emerald-800/60 px-2 py-0.5 rounded">
              {bisimGuard?.bisims_proved ?? 0} proved
            </span>
          </div>
          <div className="overflow-x-auto flex-1">
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 text-[11px] uppercase bg-slate-950/40">
                  <th className="px-4 py-2">Coinductive Stream</th>
                  <th className="px-4 py-2">Epoch / Guard</th>
                  <th className="px-4 py-2 text-right">Bisim Proof</th>
                </tr>
              </thead>
              <tbody>
                  {(bisimGuard?.streams || []).map((st) => (
                    <tr key={st.stream_id} className="border-b border-slate-800/60 hover:bg-slate-800/30">
                      <td className="px-4 py-2 text-emerald-300 font-bold">{st.stream_id}</td>
                      <td className="px-4 py-2 text-slate-200 tabular-nums">
                        C#{st.coind_epoch} · ▷^{st.guard_depth}
                      </td>
                      <td className="px-4 py-2 text-right text-rose-300 truncate max-w-[160px]" title={st.proof_hex}>
                        {st.proof_hex.slice(0, 14)}…
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>

      {/* Phase 40 Telemetry Row: Dendroidal ∞-Operad & Hawking-Page | Directed Univalence */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
          <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <Sparkles className="w-4 h-4 text-sky-400" />
                <span>Dendroidal ∞-Operad &amp; Hawking-Page Balancer</span>
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                {operadRouter?.fabric_id || 'SHE-OPERAD-GRAPH-V1'} · {hawkingPage?.balancer_id || 'SHE-HAWKING-PAGE-V1'}
              </p>
            </div>
            <span className="text-xs font-mono text-sky-300 bg-sky-950/60 border border-sky-800/60 px-2 py-0.5 rounded">
              {operadRouter?.trees_routed ?? 0} trees / {hawkingPage?.phase_shifts_total ?? 0} shifts
            </span>
          </div>
          <div className="p-4 space-y-3 text-xs font-mono">
            <div className="grid grid-cols-3 gap-2 text-center">
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">Operad Throughput</div>
                <div className="text-sky-300 font-bold tabular-nums">
                  {((operadRouter?.last_gbps ?? 0) / 1000).toFixed(1)} Tbps
                </div>
              </div>
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">Hawking Bulk Rate</div>
                <div className="text-emerald-300 font-bold tabular-nums">
                  {((hawkingPage?.last_bulk_mpps ?? 0) / 1000).toFixed(2)} Bpps
                </div>
              </div>
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">Dendroid Faults</div>
                <div className="text-amber-300 font-bold tabular-nums">{operadRouter?.dendroid_faults ?? 0}</div>
              </div>
            </div>
            <div className="space-y-1.5">
              {(operadRouter?.operads || []).map((op) => (
                <div
                  key={op.operad_id}
                  className="flex items-center justify-between px-3 py-1.5 rounded bg-slate-950/50 border border-slate-800/70"
                >
                  <span className="text-sky-300 font-semibold">{op.operad_id}</span>
                  <span className="text-slate-300 tabular-nums">
                    a={op.arity} · {(op.throughput_gbps / 1000).toFixed(1)} Tbps
                  </span>
                  <span className="text-emerald-300 text-[11px]">{op.state}</span>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
          <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-emerald-400" />
                <span>Directed Univalence Computational Prover</span>
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                {directedUniv?.prover_id || 'SHE-DIRECTED-UNIV-V1'} · Violations: {directedUniv?.functor_violations ?? 0}
              </p>
            </div>
            <span className="text-xs font-mono text-emerald-300 bg-emerald-950/60 border border-emerald-800/60 px-2 py-0.5 rounded">
              {directedUniv?.functors_proved ?? 0} proved
            </span>
          </div>
          <div className="overflow-x-auto flex-1">
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 text-[11px] uppercase bg-slate-950/40">
                  <th className="px-4 py-2">∞-Category ID</th>
                  <th className="px-4 py-2">Epoch / Hom Dim</th>
                  <th className="px-4 py-2 text-right">Directed Proof</th>
                </tr>
              </thead>
              <tbody>
                {(directedUniv?.categories || []).map((ct) => (
                  <tr key={ct.cat_id} className="border-b border-slate-800/60 hover:bg-slate-800/30">
                    <td className="px-4 py-2 text-emerald-300 font-bold">{ct.cat_id}</td>
                    <td className="px-4 py-2 text-slate-200 tabular-nums">
                      E#{ct.epoch} · hom_{ct.hom_dim}
                    </td>
                    <td className="px-4 py-2 text-right text-sky-300 truncate max-w-[160px]" title={ct.proof_hex}>
                      {ct.proof_hex.slice(0, 14)}…
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Phase 41 Telemetry Row: Derived Stack & Keldysh CTP Buffer | Synthetic Differential Sheaf */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
          <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <Sparkles className="w-4 h-4 text-indigo-400" />
                <span>Derived Stack Mesh &amp; Schwinger-Keldysh Buffer</span>
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                {derivedStack?.fabric_id || 'SHE-DERIVED-STACK-V1'} · {keldyshBuf?.buffer_id || 'SHE-KELDYSH-CTP-V1'}
              </p>
            </div>
            <span className="text-xs font-mono text-indigo-300 bg-indigo-950/60 border border-indigo-800/60 px-2 py-0.5 rounded">
              {derivedStack?.stacks_routed ?? 0} stacks / {keldyshBuf?.contours_buffered ?? 0} ctp
            </span>
          </div>
          <div className="p-4 space-y-3 text-xs font-mono">
            <div className="grid grid-cols-3 gap-2 text-center">
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">Derived Throughput</div>
                <div className="text-indigo-300 font-bold tabular-nums">
                  {((derivedStack?.last_gbps ?? 0) / 1000).toFixed(1)} Tbps
                </div>
              </div>
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">Keldysh Zero-Action</div>
                <div className="text-emerald-300 font-bold tabular-nums">
                  {((keldyshBuf?.last_rate_mpps ?? 0) / 1000).toFixed(2)} Bpps
                </div>
              </div>
              <div className="bg-slate-950/60 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-400">Descent Faults</div>
                <div className="text-amber-300 font-bold tabular-nums">{derivedStack?.descent_faults ?? 0}</div>
              </div>
            </div>
            <div className="space-y-1.5">
              {(derivedStack?.stacks || []).map((st) => (
                <div
                  key={st.stack_id}
                  className="flex items-center justify-between px-3 py-1.5 rounded bg-slate-950/50 border border-slate-800/70"
                >
                  <span className="text-indigo-300 font-semibold">{st.stack_id}</span>
                  <span className="text-slate-300 tabular-nums">
                    L={st.cotangent_dim} · {(st.throughput_gbps / 1000).toFixed(1)} Tbps
                  </span>
                  <span className="text-emerald-300 text-[11px]">{st.state}</span>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
          <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-emerald-400" />
                <span>Synthetic Differential ∞-Sheaf Verifier</span>
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                {syntheticDiff?.prover_id || 'SHE-SYNTH-DIFF-V1'} · Tangent Faults: {syntheticDiff?.tangent_faults ?? 0}
              </p>
            </div>
            <span className="text-xs font-mono text-emerald-300 bg-emerald-950/60 border border-emerald-800/60 px-2 py-0.5 rounded">
              {syntheticDiff?.bundles_proved ?? 0} proved
            </span>
          </div>
          <div className="overflow-x-auto flex-1">
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 text-[11px] uppercase bg-slate-950/40">
                  <th className="px-4 py-2">Tangent Bundle ID</th>
                  <th className="px-4 py-2">Epoch / D^k Order</th>
                  <th className="px-4 py-2 text-right">Infinitesimal Proof</th>
                </tr>
              </thead>
              <tbody>
                {(syntheticDiff?.bundles || []).map((bd) => (
                  <tr key={bd.bundle_id} className="border-b border-slate-800/60 hover:bg-slate-800/30">
                    <td className="px-4 py-2 text-emerald-300 font-bold">{bd.bundle_id}</td>
                    <td className="px-4 py-2 text-slate-200 tabular-nums">
                      E#{bd.epoch} · D^{bd.nilpotent_order}
                    </td>
                    <td className="px-4 py-2 text-right text-indigo-300 truncate max-w-[160px]" title={bd.proof_hex}>
                      {bd.proof_hex.slice(0, 14)}…
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
};
