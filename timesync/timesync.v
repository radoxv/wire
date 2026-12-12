// Module timesync provides distributed time synchronization (NTP v4 / PTP v2)
// with exact overflow-checked 4-timestamp offset/RTT/uncertainty calculation,
// strict civil/TAI vs monotonic clock separation, max-step guardrails, and
// monotonic holdover tracking over TimesyncProviderRef (V6 surface: net.timesync).
module timesync

import base.context as bctx
import base.errors
import observe
import sync

// Disjoint stable error codes for module wire.timesync (131500..131599).
pub const err_invalid_config = 131501
pub const err_uninitialized = 131502
pub const err_invalid_sample = 131503
pub const err_negative_rtt = 131504
pub const err_overflow = 131505
pub const err_step_exceeded = 131506
pub const err_domain_mismatch = 131507
pub const err_uncertainty_exceeded = 131508
pub const err_canceled = 131509
pub const err_deadline_exceeded = 131510
pub const err_provider_failed = 131511

// SyncProtocol selects the time synchronization wire protocol. Zero value .unset fails closed.
pub enum SyncProtocol {
	unset
	ntp_v4
	ptp_v2
}

// ClockDomain declares the synchronized epoch domain (never conflated with local monotonic time).
// Zero value .unset fails closed.
pub enum ClockDomain {
	unset
	wall_utc
	tai_ptp
}

// SyncQuality represents observable synchronization health and holdover degradation.
// Zero value .unset fails closed.
pub enum SyncQuality {
	unset
	unsynchronized
	locked
	holdover
	degraded
}

// TimeSample carries a raw 4-timestamp NTP/PTP exchange sample plus dispersion and monotonic observation time.
// Call destroy() on owned TimeSamples under -gc none.
pub struct TimeSample {
pub:
	protocol           SyncProtocol
	domain             ClockDomain
	source_id          string
	t1_client_tx_ns    i64
	t2_server_rx_ns    i64
	t3_server_tx_ns    i64
	t4_client_rx_ns    i64
	root_dispersion_ns u64
	stratum            u8
	observed_mono_ns   u64
mut:
	owned bool
}

fn protocol_matches_domain(proto SyncProtocol, dom ClockDomain) bool {
	return (proto == .ntp_v4 && dom == .wall_utc) || (proto == .ptp_v2 && dom == .tai_ptp)
}

// new_time_sample constructs an owned TimeSample cloning source_id for external TimesyncProviderRef implementations.
pub fn new_time_sample(sample TimeSample) !TimeSample {
	_ = sample
	return errors.new_literal(err_invalid_sample, .unsupported, 'not implemented')
}

// validate verifies protocol-to-domain binding (ntp_v4->wall_utc, ptp_v2->tai_ptp), source_id, stratum, and monotonicity.
pub fn (s &TimeSample) validate() ! {
	if s.protocol == .unset || s.domain == .unset || s.source_id == '' {
		return errors.new_literal(err_invalid_sample, .invalid_input, 'invalid timesync sample metadata')
	}
	if !protocol_matches_domain(s.protocol, s.domain) {
		return errors.new_literal(err_domain_mismatch, .conflict, 'timesync protocol and clock domain do not match')
	}
	if s.protocol == .ntp_v4 && (s.stratum == 0 || s.stratum > 15) {
		return errors.new_literal(err_invalid_sample, .invalid_input, 'ntp stratum must be in 1..15')
	}
	if s.t4_client_rx_ns < s.t1_client_tx_ns || s.t3_server_tx_ns < s.t2_server_rx_ns {
		return errors.new_literal(err_invalid_sample, .invalid_input, 'non-monotonic timestamps in time sample')
	}
}

// destroy releases owned source_id string idempotently under -gc none.
pub fn (mut s TimeSample) destroy() {
	if !s.owned {
		return
	}
	s.owned = false
}

// ClockOffset holds an exact signed offset, round-trip delay, and uncertainty bound in nanoseconds.
// 0-heap pure value type.
pub struct ClockOffset {
pub:
	domain           ClockDomain
	offset_ns        i64
	rtt_ns           u64
	uncertainty_ns   u64
	computed_mono_ns u64
}

// compute_offset computes exact overflow-checked 4-timestamp NTP/PTP offset, RTT, and uncertainty.
// Fails closed with err_negative_rtt if server residency exceeds client span, or err_overflow on i64 overflow.
pub fn compute_offset(sample &TimeSample) !ClockOffset {
	_ = sample
	return errors.new_literal(err_invalid_sample, .unsupported, 'not implemented')
}

// SyncStatus reports synchronization quality, latest ClockOffset, and monotonic holdover duration.
// 0-heap pure value type.
pub struct SyncStatus {
pub:
	protocol            SyncProtocol
	domain              ClockDomain
	quality             SyncQuality
	offset              ClockOffset
	last_sync_mono_ns   u64
	holdover_elapsed_ns u64
	max_holdover_ns     u64
	sample_count        u64
}

// is_synchronized reports true iff at least one sample has been accepted on a valid domain and
// quality is .locked or .holdover within a positive max_holdover_ns ceiling.
pub fn (s SyncStatus) is_synchronized() bool {
	if s.sample_count == 0 || s.protocol == .unset || s.domain == .unset || s.max_holdover_ns == 0 {
		return false
	}
	return s.quality == .locked
		|| (s.quality == .holdover && s.holdover_elapsed_ns <= s.max_holdover_ns)
}

// TimesyncPollFn is the provider callback polling a fresh TimeSample from an NTP/PTP daemon or peer.
pub type TimesyncPollFn = fn (voidptr, mut bctx.Context) !TimeSample

// TimesyncProviderRef is a non-owning vtable bridging timesync.Synchronizer to an NTP/PTP provider.
// Zero value TimesyncProviderRef{} fails closed.
pub struct TimesyncProviderRef {
pub:
	self    voidptr
	poll_fn TimesyncPollFn = unsafe { nil }
	name    string
}

// validate verifies TimesyncProviderRef callback and name.
pub fn (p TimesyncProviderRef) validate() ! {
	if p.poll_fn == unsafe { nil } || p.name == '' {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid timesync provider ref')
	}
}

// SyncConfig configures protocol, domain, uncertainty/step/holdover ceilings, and monotonic clock.
// Zero value SyncConfig{} fails closed.
pub struct SyncConfig {
pub:
	protocol           SyncProtocol
	domain             ClockDomain
	max_uncertainty_ns u64
	max_step_ns        u64
	max_holdover_ns    u64
	holdover_enter_ns  u64
	clock              observe.ClockRef
}

// validate checks protocol/domain pairing, positive thresholds (0 < holdover_enter_ns <= max_holdover_ns), and ClockRef.
pub fn (c SyncConfig) validate() ! {
	if c.protocol == .unset || c.domain == .unset || c.max_uncertainty_ns == 0
		|| c.max_step_ns == 0 || c.max_holdover_ns == 0 || c.holdover_enter_ns == 0
		|| c.holdover_enter_ns > c.max_holdover_ns || !c.clock.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid timesync config')
	}
	if !protocol_matches_domain(c.protocol, c.domain) {
		return errors.new_literal(err_domain_mismatch, .conflict, 'timesync config protocol and clock domain do not match')
	}
}

// Synchronizer tracks NTP/PTP offsets and monotonic holdover transitions without mutating OS clocks.
// Single owner; call destroy() idempotently under -gc none.
pub struct Synchronizer {
mut:
	cfg               SyncConfig
	provider          TimesyncProviderRef
	last_offset       ClockOffset
	last_sync_mono_ns u64
	sample_count      u64
	has_sync          bool
	mtx               &sync.Mutex = unsafe { nil }
	initialized       bool
}

// new_synchronizer validates cfg and provider before constructing a Synchronizer.
pub fn new_synchronizer(cfg SyncConfig, provider TimesyncProviderRef) !Synchronizer {
	_ = cfg
	_ = provider
	return errors.new_literal(err_invalid_config, .unsupported, 'not implemented')
}

// poll requests a fresh TimeSample from provider and ingests it atomically.
pub fn (mut s Synchronizer) poll(mut ctx bctx.Context) !SyncStatus {
	_ = ctx
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// ingest_sample validates protocol/domain, step, and uncertainty limits and updates state atomically.
pub fn (mut s Synchronizer) ingest_sample(sample &TimeSample) !SyncStatus {
	_ = sample
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// status evaluates current SyncStatus including monotonic holdover/degraded transitions.
pub fn (mut s Synchronizer) status() !SyncStatus {
	return errors.new_literal(err_uninitialized, .unsupported, 'not implemented')
}

// destroy releases owned Synchronizer state idempotently under -gc none.
pub fn (mut s Synchronizer) destroy() {
	if !s.initialized {
		return
	}
	s.initialized = false
}
