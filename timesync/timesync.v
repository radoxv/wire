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

fn clone_str(s string) string {
	return if s == '' { '' } else { s.clone() }
}

fn free_str_only(s string) {
	if s != '' {
		unsafe { s.free() }
	}
}

fn checked_sub_i64(a i64, b i64) !i64 {
	min_i64 := i64(-9223372036854775807 - 1)
	max_i64 := i64(9223372036854775807)
	if (b > 0 && a < min_i64 + b) || (b < 0 && a > max_i64 + b) {
		return errors.new_literal(err_overflow, .invalid_input, 'signed 64-bit subtraction overflow')
	}
	return a - b
}

fn abs_i64_to_u64(v i64) u64 {
	if v >= 0 {
		return u64(v)
	}
	return u64(-(v + 1)) + u64(1)
}

fn check_ts_ctx(ctx &bctx.Context) ! {
	ctx.check() or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == bctx.err_deadline_exceeded {
			return errors.new_literal(err_deadline_exceeded, .timeout, 'context deadline exceeded')
		}
		return errors.new_literal(err_canceled, .canceled, 'context canceled')
	}
}

// new_time_sample constructs an owned TimeSample cloning source_id for external TimesyncProviderRef implementations.
pub fn new_time_sample(sample TimeSample) !TimeSample {
	sample.validate()!
	return TimeSample{
		protocol:           sample.protocol
		domain:             sample.domain
		source_id:          clone_str(sample.source_id)
		t1_client_tx_ns:    sample.t1_client_tx_ns
		t2_server_rx_ns:    sample.t2_server_rx_ns
		t3_server_tx_ns:    sample.t3_server_tx_ns
		t4_client_rx_ns:    sample.t4_client_rx_ns
		root_dispersion_ns: sample.root_dispersion_ns
		stratum:            sample.stratum
		observed_mono_ns:   sample.observed_mono_ns
		owned:              true
	}
}

// validate verifies protocol-to-domain binding (ntp_v4->wall_utc, ptp_v2->tai_ptp), source_id, stratum, and monotonicity.
pub fn (s &TimeSample) validate() ! {
	if s == unsafe { nil } {
		return errors.new_literal(err_invalid_sample, .invalid_input, 'nil timesync sample')
	}
	validate_sample_val(*s)!
}

fn validate_sample_val(s TimeSample) ! {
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
	free_str_only(s.source_id)
	s = TimeSample{}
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
	if sample == unsafe { nil } {
		return errors.new_literal(err_invalid_sample, .invalid_input, 'nil timesync sample')
	}
	return compute_offset_val(*sample)
}

fn compute_offset_val(sample TimeSample) !ClockOffset {
	validate_sample_val(sample)!
	d1 := checked_sub_i64(sample.t2_server_rx_ns, sample.t1_client_tx_ns)!
	d2 := checked_sub_i64(sample.t3_server_tx_ns, sample.t4_client_rx_ns)!
	offset_ns := if (d1 >= 0 && d2 < 0) || (d1 < 0 && d2 >= 0) {
		// Opposite signs: d1 + d2 cannot overflow i64.
		(d1 + d2) / 2
	} else {
		(d1 / 2) + (d2 / 2) + ((d1 % 2 + d2 % 2) / 2)
	}
	client_span := checked_sub_i64(sample.t4_client_rx_ns, sample.t1_client_tx_ns)!
	server_span := checked_sub_i64(sample.t3_server_tx_ns, sample.t2_server_rx_ns)!
	if client_span < server_span {
		return errors.new_literal(err_negative_rtt, .corrupt, 'server residency exceeded client span')
	}
	rtt_ns := u64(client_span - server_span)
	half_rtt := rtt_ns / 2
	max_u64 := u64(18446744073709551615)
	if max_u64 - half_rtt < sample.root_dispersion_ns {
		return errors.new_literal(err_overflow, .invalid_input, 'uncertainty bound overflow')
	}
	uncertainty_ns := half_rtt + sample.root_dispersion_ns
	return ClockOffset{
		domain:           sample.domain
		offset_ns:        offset_ns
		rtt_ns:           rtt_ns
		uncertainty_ns:   uncertainty_ns
		computed_mono_ns: sample.observed_mono_ns
	}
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

fn (s &Synchronizer) status_locked(now_mono_ns u64) SyncStatus {
	if !s.has_sync {
		return SyncStatus{
			protocol:            s.cfg.protocol
			domain:              s.cfg.domain
			quality:             .unsynchronized
			offset:              ClockOffset{
				domain: s.cfg.domain
			}
			last_sync_mono_ns:   0
			holdover_elapsed_ns: 0
			max_holdover_ns:     s.cfg.max_holdover_ns
			sample_count:        s.sample_count
		}
	}
	elapsed := if now_mono_ns >= s.last_sync_mono_ns {
		now_mono_ns - s.last_sync_mono_ns
	} else {
		u64(0)
	}
	quality := if elapsed < s.cfg.holdover_enter_ns {
		SyncQuality.locked
	} else if elapsed <= s.cfg.max_holdover_ns {
		SyncQuality.holdover
	} else {
		SyncQuality.degraded
	}
	return SyncStatus{
		protocol:            s.cfg.protocol
		domain:              s.cfg.domain
		quality:             quality
		offset:              s.last_offset
		last_sync_mono_ns:   s.last_sync_mono_ns
		holdover_elapsed_ns: elapsed
		max_holdover_ns:     s.cfg.max_holdover_ns
		sample_count:        s.sample_count
	}
}

// new_synchronizer validates cfg and provider before constructing a Synchronizer.
pub fn new_synchronizer(cfg SyncConfig, provider TimesyncProviderRef) !Synchronizer {
	cfg.validate()!
	provider.validate()!
	return Synchronizer{
		cfg:         cfg
		provider:    provider
		mtx:         sync.new_mutex()
		initialized: true
	}
}

// poll requests a fresh TimeSample from provider and ingests it atomically.
pub fn (mut s Synchronizer) poll(mut ctx bctx.Context) !SyncStatus {
	if !s.initialized || s.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'synchronizer not initialized')
	}
	check_ts_ctx(&ctx)!
	mut sample := s.provider.poll_fn(s.provider.self, mut ctx) or {
		code := errors.code_of(err)
		errors.destroy_error(err)
		if code == bctx.err_deadline_exceeded || code == err_deadline_exceeded {
			return errors.new_literal(err_deadline_exceeded, .timeout, 'timesync provider deadline exceeded')
		}
		if code == bctx.err_canceled || code == err_canceled {
			return errors.new_literal(err_canceled, .canceled, 'timesync provider canceled')
		}
		return errors.new_literal(err_provider_failed, .unavailable, 'timesync provider failed')
	}
	defer {
		sample.destroy()
	}
	return s.ingest_sample_val(sample)
}

// ingest_sample validates protocol/domain, step, and uncertainty limits and updates state atomically.
pub fn (mut s Synchronizer) ingest_sample(sample &TimeSample) !SyncStatus {
	if sample == unsafe { nil } {
		return errors.new_literal(err_invalid_sample, .invalid_input, 'nil timesync sample')
	}
	return s.ingest_sample_val(*sample)
}

fn (mut s Synchronizer) ingest_sample_val(sample TimeSample) !SyncStatus {
	if !s.initialized || s.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'synchronizer not initialized')
	}
	validate_sample_val(sample)!
	if sample.protocol != s.cfg.protocol || sample.domain != s.cfg.domain {
		return errors.new_literal(err_domain_mismatch, .conflict, 'timesync sample protocol or domain mismatch')
	}
	off := compute_offset_val(sample)!
	if off.uncertainty_ns > s.cfg.max_uncertainty_ns {
		return errors.new_literal(err_uncertainty_exceeded, .conflict, 'timesync sample uncertainty exceeded')
	}
	if abs_i64_to_u64(off.offset_ns) > s.cfg.max_step_ns {
		return errors.new_literal(err_step_exceeded, .conflict, 'timesync sample step exceeded')
	}
	now_mono := s.cfg.clock.now_mono_ns() or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'timesync clock failed')
	}
	s.mtx.lock()
	defer {
		s.mtx.unlock()
	}
	if s.has_sync && sample.observed_mono_ns < s.last_sync_mono_ns {
		return errors.new_literal(err_invalid_sample, .invalid_input, 'stale timesync sample observed_mono_ns')
	}
	s.last_offset = off
	s.last_sync_mono_ns = now_mono
	s.sample_count++
	s.has_sync = true
	return s.status_locked(now_mono)
}

// status evaluates current SyncStatus including monotonic holdover/degraded transitions.
pub fn (mut s Synchronizer) status() !SyncStatus {
	if !s.initialized || s.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'synchronizer not initialized')
	}
	now_mono := s.cfg.clock.now_mono_ns() or {
		errors.destroy_error(err)
		return errors.new_literal(err_provider_failed, .unavailable, 'timesync clock failed')
	}
	s.mtx.lock()
	defer {
		s.mtx.unlock()
	}
	return s.status_locked(now_mono)
}

// destroy releases owned Synchronizer state idempotently under -gc none.
pub fn (mut s Synchronizer) destroy() {
	if !s.initialized {
		return
	}
	s.initialized = false
	if s.mtx != unsafe { nil } {
		s.mtx.destroy()
		unsafe {
			free(s.mtx)
		}
		s.mtx = unsafe { nil }
	}
	s = Synchronizer{}
}
