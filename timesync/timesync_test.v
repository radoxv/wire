module timesync

import base.clock
import base.context as bctx
import base.errors
import observe
import time

struct MockTsProvider {
mut:
	calls  int
	sample TimeSample
	fail   bool
}

fn mock_ts_poll(self voidptr, mut ctx bctx.Context) !TimeSample {
	_ = ctx
	mut p := unsafe { &MockTsProvider(self) }
	p.calls++
	if p.fail {
		return errors.new_literal(err_provider_failed, .unavailable, 'ntp peer unreachable')
	}
	return new_time_sample(p.sample)
}

fn test_time_sample_validate_and_destroy() ! {
	mut s := new_time_sample(TimeSample{
		protocol:           .ntp_v4
		domain:             .wall_utc
		source_id:          'ntp.pool.test'
		t1_client_tx_ns:    1000
		t2_server_rx_ns:    2000
		t3_server_tx_ns:    2500
		t4_client_rx_ns:    3000
		root_dispersion_ns: 100
		stratum:            2
		observed_mono_ns:   5000
	})!
	defer {
		s.destroy()
	}
	s.validate()!
	s.destroy()
	s.destroy()

	bad_stratum := TimeSample{
		protocol:        .ntp_v4
		domain:          .wall_utc
		source_id:       'ntp.pool.test'
		t1_client_tx_ns: 100
		t2_server_rx_ns: 200
		t3_server_tx_ns: 300
		t4_client_rx_ns: 400
		stratum:         0
	}
	if _ := bad_stratum.validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_sample
		errors.destroy_error(err)
	}

	bad_dom := TimeSample{
		protocol:        .ntp_v4
		domain:          .tai_ptp
		source_id:       'ntp.pool.test'
		t1_client_tx_ns: 100
		t2_server_rx_ns: 200
		t3_server_tx_ns: 300
		t4_client_rx_ns: 400
		stratum:         1
	}
	if _ := bad_dom.validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_domain_mismatch
		errors.destroy_error(err)
	}
}

fn test_compute_offset_signed_negative_rtt_and_overflow() ! {
	pos := TimeSample{
		protocol:           .ntp_v4
		domain:             .wall_utc
		source_id:          'ntp1'
		t1_client_tx_ns:    1_000_000_000
		t2_server_rx_ns:    1_010_000_000
		t3_server_tx_ns:    1_012_000_000
		t4_client_rx_ns:    1_012_000_000
		root_dispersion_ns: 100_000
		stratum:            1
		observed_mono_ns:   100
	}
	off_pos := compute_offset(&pos)!
	assert off_pos.offset_ns == 5_000_000
	assert off_pos.rtt_ns == 10_000_000
	assert off_pos.uncertainty_ns == 5_100_000

	neg := TimeSample{
		protocol:           .ptp_v2
		domain:             .tai_ptp
		source_id:          'ptp-gm'
		t1_client_tx_ns:    1_000_000_000
		t2_server_rx_ns:    999_000_000
		t3_server_tx_ns:    1_001_000_000
		t4_client_rx_ns:    1_010_000_000
		root_dispersion_ns: 200_000
		stratum:            0
		observed_mono_ns:   200
	}
	off_neg := compute_offset(&neg)!
	assert off_neg.offset_ns == -5_000_000
	assert off_neg.rtt_ns == 8_000_000
	assert off_neg.uncertainty_ns == 4_200_000

	neg_rtt := TimeSample{
		protocol:        .ntp_v4
		domain:          .wall_utc
		source_id:       'ntp1'
		t1_client_tx_ns: 1_000
		t2_server_rx_ns: 1_000
		t3_server_tx_ns: 2_000
		t4_client_rx_ns: 1_500
		stratum:         1
	}
	if _ := compute_offset(&neg_rtt) {
		assert false
	} else {
		assert errors.code_of(err) == err_negative_rtt
		errors.destroy_error(err)
	}

	ovf := TimeSample{
		protocol:        .ntp_v4
		domain:          .wall_utc
		source_id:       'ntp1'
		t1_client_tx_ns: i64(-9000000000000000000)
		t2_server_rx_ns: i64(9000000000000000000)
		t3_server_tx_ns: i64(9000000000000000000)
		t4_client_rx_ns: i64(0)
		stratum:         1
	}
	if _ := compute_offset(&ovf) {
		assert false
	} else {
		assert errors.code_of(err) == err_overflow
		errors.destroy_error(err)
	}
}

fn test_synchronizer_poll_ingest_step_guard_and_holdover() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut prov_state := MockTsProvider{
		sample: TimeSample{
			protocol:           .ntp_v4
			domain:             .wall_utc
			source_id:          'ntp-primary'
			t1_client_tx_ns:    1_000_000_000
			t2_server_rx_ns:    1_001_000_000
			t3_server_tx_ns:    1_002_000_000
			t4_client_rx_ns:    1_003_000_000
			root_dispersion_ns: 50_000
			stratum:            2
			observed_mono_ns:   1_000_000
		}
	}
	prov := TimesyncProviderRef{
		self:    &prov_state
		poll_fn: mock_ts_poll
		name:    'mock-ntp'
	}
	if mut bad_s := new_synchronizer(SyncConfig{}, prov) {
		bad_s.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	mut syncer := new_synchronizer(SyncConfig{
		protocol:           .ntp_v4
		domain:             .wall_utc
		max_uncertainty_ns: u64(10_000_000)
		max_step_ns:        u64(5_000_000)
		holdover_enter_ns:  u64(10_000_000_000)
		max_holdover_ns:    u64(30_000_000_000)
		clock:              clk
	}, prov)!
	defer {
		syncer.destroy()
	}

	st0 := syncer.status()!
	assert st0.quality == .unsynchronized
	assert !st0.is_synchronized()

	mut root := bctx.background()
	st1 := syncer.poll(mut root)!
	assert st1.quality == .locked
	assert st1.is_synchronized()
	assert st1.sample_count == 1
	assert st1.offset.offset_ns == 0

	big_step := TimeSample{
		protocol:           .ntp_v4
		domain:             .wall_utc
		source_id:          'ntp-primary'
		t1_client_tx_ns:    1_000_000_000
		t2_server_rx_ns:    1_020_000_000
		t3_server_tx_ns:    1_021_000_000
		t4_client_rx_ns:    1_001_000_000
		root_dispersion_ns: 0
		stratum:            2
	}
	if _ := syncer.ingest_sample(&big_step) {
		assert false
	} else {
		assert errors.code_of(err) == err_step_exceeded
		errors.destroy_error(err)
	}
	st_after := syncer.status()!
	assert st_after.sample_count == 1

	// Stale / out-of-order observed_mono_ns must be rejected atomically with err_invalid_sample.
	stale := TimeSample{
		protocol:           .ntp_v4
		domain:             .wall_utc
		source_id:          'ntp-primary'
		t1_client_tx_ns:    1_000_000_000
		t2_server_rx_ns:    1_001_000_000
		t3_server_tx_ns:    1_002_000_000
		t4_client_rx_ns:    1_003_000_000
		root_dispersion_ns: 50_000
		stratum:            2
		observed_mono_ns:   999_999
	}
	if _ := syncer.ingest_sample(&stale) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_sample
		errors.destroy_error(err)
	}
	st_after_stale := syncer.status()!
	assert st_after_stale.sample_count == 1

	mc.advance(u64(10_000_000_000))!
	st2 := syncer.status()!
	assert st2.quality == .holdover
	assert st2.is_synchronized()

	mc.advance(u64(25_000_000_000))!
	st3 := syncer.status()!
	assert st3.quality == .degraded
	assert !st3.is_synchronized()

	mut cctx, mut cancel := bctx.with_cancel_bounded(mut root, 4, 4)!
	defer {
		cancel.close()
		cctx.destroy()
	}
	cancel.cancel()
	if _ := syncer.poll(mut cctx) {
		assert false
	} else {
		assert errors.code_of(err) == err_canceled
		errors.destroy_error(err)
	}

	syncer.destroy()
	syncer.destroy()
}

fn test_timesync_nil_sample_fails_closed() ! {
	nil_sample := &TimeSample(unsafe { nil })
	if _ := nil_sample.validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_sample
		errors.destroy_error(err)
	}
	if _ := compute_offset(unsafe { nil }) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_sample
		errors.destroy_error(err)
	}
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut prov_state := MockTsProvider{}
	mut syncer := new_synchronizer(SyncConfig{
		protocol:           .ntp_v4
		domain:             .wall_utc
		max_uncertainty_ns: u64(10_000_000)
		max_step_ns:        u64(5_000_000)
		holdover_enter_ns:  u64(10_000_000_000)
		max_holdover_ns:    u64(30_000_000_000)
		clock:              clk
	}, TimesyncProviderRef{
		self:    &prov_state
		poll_fn: mock_ts_poll
		name:    'mock-ntp-nil'
	})!
	defer {
		syncer.destroy()
	}
	if _ := syncer.ingest_sample(unsafe { nil }) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_sample
		errors.destroy_error(err)
	}
}
