module main

import base.clock
import base.context as bctx
import base.errors
import drift_v
import observe
import time
import wire.timesync
import x.json2

struct DriftTsProvider {
mut:
	sample timesync.TimeSample
}

fn drift_ts_poll(self voidptr, mut ctx bctx.Context) !timesync.TimeSample {
	_ = ctx
	p := unsafe { &DriftTsProvider(self) }
	return timesync.new_time_sample(p.sample)
}

fn run_timesync_case(mut ctx drift_v.DriftContext, case_id string) ! {
	op := ctx.when_str(case_id, 'operation')!
	mut ok := true
	mut err_code := ''
	mut category := ''
	mut status := ''
	mut int_out := i64(0)
	mut int_sec := i64(0)
	mut bool_out := false
	mut bool_sec := false
	mut text_out := ''
	observed_writes := []string{}

	match op {
		'ts_compute_signed_offset' {
			s := timesync.TimeSample{
				protocol:           .ntp_v4
				domain:             .wall_utc
				source_id:          'ntp1'
				t1_client_tx_ns:    1_000_000_000
				t2_server_rx_ns:    1_010_000_000
				t3_server_tx_ns:    1_012_000_000
				t4_client_rx_ns:    1_012_000_000
				root_dispersion_ns: 100_000
				stratum:            1
			}
			off := timesync.compute_offset(&s)!
			int_out = off.offset_ns
			int_sec = i64(off.rtt_ns)
		}
		'ts_negative_rtt_rejected' {
			s := timesync.TimeSample{
				protocol:        .ntp_v4
				domain:          .wall_utc
				source_id:       'ntp1'
				t1_client_tx_ns: 1_000
				t2_server_rx_ns: 1_000
				t3_server_tx_ns: 2_000
				t4_client_rx_ns: 1_500
				stratum:         1
			}
			if _ := timesync.compute_offset(&s) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'ts_overflow_rejected' {
			s := timesync.TimeSample{
				protocol:        .ntp_v4
				domain:          .wall_utc
				source_id:       'ntp1'
				t1_client_tx_ns: i64(-9000000000000000000)
				t2_server_rx_ns: i64(9000000000000000000)
				t3_server_tx_ns: i64(9000000000000000000)
				t4_client_rx_ns: i64(0)
				stratum:         1
			}
			if _ := timesync.compute_offset(&s) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'ts_step_exceeded_atomic' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1000)!
			defer {
				mc.destroy()
			}
			clk := observe.manual_clock_ref(mc)!
			mut st := DriftTsProvider{}
			prov := timesync.TimesyncProviderRef{
				self:    &st
				poll_fn: drift_ts_poll
				name:    'drift-ntp'
			}
			mut syncer := timesync.new_synchronizer(timesync.SyncConfig{
				protocol:           .ntp_v4
				domain:             .wall_utc
				max_uncertainty_ns: u64(20_000_000)
				max_step_ns:        u64(5_000_000)
				holdover_enter_ns:  u64(10_000_000_000)
				max_holdover_ns:    u64(30_000_000_000)
				clock:              clk
			}, prov)!
			defer {
				syncer.destroy()
			}
			good := timesync.TimeSample{
				protocol:        .ntp_v4
				domain:          .wall_utc
				source_id:       'ntp1'
				t1_client_tx_ns: 1_000_000_000
				t2_server_rx_ns: 1_001_000_000
				t3_server_tx_ns: 1_002_000_000
				t4_client_rx_ns: 1_003_000_000
				stratum:         1
			}
			_ = syncer.ingest_sample(&good)!
			bad := timesync.TimeSample{
				protocol:        .ntp_v4
				domain:          .wall_utc
				source_id:       'ntp1'
				t1_client_tx_ns: 1_000_000_000
				t2_server_rx_ns: 1_020_000_000
				t3_server_tx_ns: 1_021_000_000
				t4_client_rx_ns: 1_001_000_000
				stratum:         1
			}
			if _ := syncer.ingest_sample(&bad) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			cur := syncer.status()!
			int_out = i64(cur.sample_count)
		}
		'ts_domain_mismatch' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1000)!
			defer {
				mc.destroy()
			}
			clk := observe.manual_clock_ref(mc)!
			mut st := DriftTsProvider{}
			prov := timesync.TimesyncProviderRef{
				self:    &st
				poll_fn: drift_ts_poll
				name:    'drift-ntp'
			}
			mut syncer := timesync.new_synchronizer(timesync.SyncConfig{
				protocol:           .ntp_v4
				domain:             .wall_utc
				max_uncertainty_ns: u64(20_000_000)
				max_step_ns:        u64(5_000_000)
				holdover_enter_ns:  u64(10_000_000_000)
				max_holdover_ns:    u64(30_000_000_000)
				clock:              clk
			}, prov)!
			defer {
				syncer.destroy()
			}
			ptp_s := timesync.TimeSample{
				protocol:        .ptp_v2
				domain:          .tai_ptp
				source_id:       'ptp-gm'
				t1_client_tx_ns: 1_000
				t2_server_rx_ns: 1_100
				t3_server_tx_ns: 1_200
				t4_client_rx_ns: 1_300
			}
			if _ := syncer.ingest_sample(&ptp_s) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'ts_uncertainty_exceeded' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1000)!
			defer {
				mc.destroy()
			}
			clk := observe.manual_clock_ref(mc)!
			mut st := DriftTsProvider{}
			prov := timesync.TimesyncProviderRef{
				self:    &st
				poll_fn: drift_ts_poll
				name:    'drift-ntp'
			}
			mut syncer := timesync.new_synchronizer(timesync.SyncConfig{
				protocol:           .ntp_v4
				domain:             .wall_utc
				max_uncertainty_ns: u64(1_000_000)
				max_step_ns:        u64(5_000_000)
				holdover_enter_ns:  u64(10_000_000_000)
				max_holdover_ns:    u64(30_000_000_000)
				clock:              clk
			}, prov)!
			defer {
				syncer.destroy()
			}
			high_unc := timesync.TimeSample{
				protocol:           .ntp_v4
				domain:             .wall_utc
				source_id:          'ntp1'
				t1_client_tx_ns:    1_000_000_000
				t2_server_rx_ns:    1_002_000_000
				t3_server_tx_ns:    1_003_000_000
				t4_client_rx_ns:    1_005_000_000
				root_dispersion_ns: 500_000
				stratum:            1
			}
			if _ := syncer.ingest_sample(&high_unc) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'ts_holdover_transitions' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1000)!
			defer {
				mc.destroy()
			}
			clk := observe.manual_clock_ref(mc)!
			mut st := DriftTsProvider{}
			prov := timesync.TimesyncProviderRef{
				self:    &st
				poll_fn: drift_ts_poll
				name:    'drift-ntp'
			}
			mut syncer := timesync.new_synchronizer(timesync.SyncConfig{
				protocol:           .ntp_v4
				domain:             .wall_utc
				max_uncertainty_ns: u64(20_000_000)
				max_step_ns:        u64(5_000_000)
				holdover_enter_ns:  u64(10_000_000_000)
				max_holdover_ns:    u64(30_000_000_000)
				clock:              clk
			}, prov)!
			defer {
				syncer.destroy()
			}
			good := timesync.TimeSample{
				protocol:        .ntp_v4
				domain:          .wall_utc
				source_id:       'ntp1'
				t1_client_tx_ns: 1_000_000_000
				t2_server_rx_ns: 1_001_000_000
				t3_server_tx_ns: 1_002_000_000
				t4_client_rx_ns: 1_003_000_000
				stratum:         1
			}
			st0 := syncer.ingest_sample(&good)!
			mc.advance(u64(10_000_000_000))!
			st1 := syncer.status()!
			bool_out = st0.quality == .locked && st1.quality == .holdover
			mc.advance(u64(25_000_000_000))!
			st2 := syncer.status()!
			status = if st2.quality == .degraded { 'degraded' } else { 'other' }
			bool_sec = st2.is_synchronized()
		}
		'ts_invalid_stratum_zero' {
			s := timesync.TimeSample{
				protocol:        .ntp_v4
				domain:          .wall_utc
				source_id:       'ntp1'
				t1_client_tx_ns: 100
				t2_server_rx_ns: 200
				t3_server_tx_ns: 300
				t4_client_rx_ns: 400
				stratum:         0
			}
			if _ := timesync.compute_offset(&s) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'ts_negative_offset_and_uncertainty' {
			s := timesync.TimeSample{
				protocol:           .ptp_v2
				domain:             .tai_ptp
				source_id:          'ptp-gm'
				t1_client_tx_ns:    1_000_000_000
				t2_server_rx_ns:    999_000_000
				t3_server_tx_ns:    1_001_000_000
				t4_client_rx_ns:    1_010_000_000
				root_dispersion_ns: 1_200_000
			}
			off := timesync.compute_offset(&s)!
			int_out = off.offset_ns
			int_sec = i64(off.uncertainty_ns)
		}
		else {
			return error('unsupported operation: ${op}')
		}
	}

	mut obs_map := map[string]json2.Any{}
	obs_map['ok'] = json2.Any(ok)
	obs_map['error_code'] = json2.Any(err_code)
	obs_map['category'] = json2.Any(category)
	obs_map['status'] = json2.Any(status)
	obs_map['int_output'] = json2.Any(int_out)
	obs_map['int_secondary'] = json2.Any(int_sec)
	obs_map['bool_output'] = json2.Any(bool_out)
	obs_map['bool_secondary'] = json2.Any(bool_sec)
	obs_map['text_output'] = json2.Any(text_out)
	obs := json2.Any(obs_map).json_str()
	defer {
		unsafe {
			obs.free()
			if err_code != '' {
				err_code.free()
			}
		}
	}
	ctx.check_projection(case_id, obs)!
	if !ctx.in_mutation {
		payload := json2.decode[json2.Any](obs)!
		ctx.record_observation_with_writes(case_id, payload, observed_writes)
	}
}

fn test_wire_timesync_contract() ! {
	cases := [
		'ntp-4-timestamp-signed-offset-and-rtt',
		'negative-rtt-rejected-corrupt',
		'overflowing-timestamps-rejected',
		'step-limit-exceeded-atomic',
		'domain-mismatch-rejected',
		'uncertainty-exceeded-rejected',
		'monotonic-holdover-and-degraded-transitions',
		'invalid-ntp-stratum-zero-rejected',
		'negative-signed-offset-and-exact-uncertainty',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'wire-timesync'
		test:     'tools.drift.tests.wire_timesync_drift_test#test_wire_timesync_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_timesync_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
