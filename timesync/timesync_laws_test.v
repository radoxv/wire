module timesync

import base.clock
import base.context as bctx
import base.errors
import observe
import time

struct TsPrng {
mut:
	s u64
}

fn (mut p TsPrng) next() u64 {
	p.s += u64(0x9e3779b97f4a7c15)
	mut z := p.s
	z = (z ^ (z >> 30)) * u64(0xbf58476d1ce4e5b9)
	z = (z ^ (z >> 27)) * u64(0x94d049bb133111eb)
	return z ^ (z >> 31)
}

fn oracle_offset(t1 i64, t2 i64, t3 i64, t4 i64) (i64, u64) {
	// Independent direct calculation for bounded timestamps.
	d1 := t2 - t1
	d2 := t3 - t4
	sum_half := (d1 + d2) / 2
	rtt := u64((t4 - t1) - (t3 - t2))
	return sum_half, rtt
}

fn test_law_4timestamp_offset_rtt_uncertainty_oracle() ! {
	mut prng := TsPrng{
		s: u64(0x517cc1b727220a95)
	}
	for i := 0; i < 100; i++ {
		t1 := i64(1_000_000_000_000) + i64(prng.next() % 1_000_000_000)
		client_span := i64(1000 + (prng.next() % 50_000_000))
		server_span := i64(prng.next() % u64(client_span))
		skew := i64(prng.next() % 20_000_000) - i64(10_000_000)
		t4 := t1 + client_span
		t2 := t1 + skew
		t3 := t2 + server_span
		disp := u64(prng.next() % 100_000)

		s := TimeSample{
			protocol:           .ptp_v2
			domain:             .tai_ptp
			source_id:          'ptp-law'
			t1_client_tx_ns:    t1
			t2_server_rx_ns:    t2
			t3_server_tx_ns:    t3
			t4_client_rx_ns:    t4
			root_dispersion_ns: disp
			observed_mono_ns:   u64(i)
		}
		got := compute_offset(&s)!
		exp_off, exp_rtt := oracle_offset(t1, t2, t3, t4)
		assert got.offset_ns == exp_off
		assert got.rtt_ns == exp_rtt
		assert got.uncertainty_ns == (exp_rtt / 2) + disp
	}

	// Explicit mixed-sign odd (d1, d2) cases with d1 >= d2 (rtt >= 0): (2, -1) -> 0, (4, -3) -> 0, (3, -4) -> 0.
	mixed_cases := [
		[i64(100), 102, 102, 103, 0]!,
		[i64(100), 104, 104, 107, 0]!,
		[i64(100), 103, 103, 107, 0]!,
	]
	defer {
		unsafe { (&array(&mixed_cases)).free() }
	}
	for c in mixed_cases {
		s := TimeSample{
			protocol:        .ptp_v2
			domain:          .tai_ptp
			source_id:       'ptp-odd'
			t1_client_tx_ns: c[0]
			t2_server_rx_ns: c[1]
			t3_server_tx_ns: c[2]
			t4_client_rx_ns: c[3]
		}
		got := compute_offset(&s)!
		assert got.offset_ns == c[4]
	}

	// Negative RTT case must fail closed with err_negative_rtt
	bad := TimeSample{
		protocol:        .ptp_v2
		domain:          .tai_ptp
		source_id:       'ptp-law'
		t1_client_tx_ns: 1000
		t2_server_rx_ns: 1000
		t3_server_tx_ns: 2001
		t4_client_rx_ns: 2000
	}
	if _ := compute_offset(&bad) {
		assert false
	} else {
		assert errors.code_of(err) == err_negative_rtt
		errors.destroy_error(err)
	}
}

fn law_dummy_poll(self voidptr, mut ctx bctx.Context) !TimeSample {
	_ = self
	_ = ctx
	return errors.new_literal(err_provider_failed, .unavailable, 'unused')
}

fn test_law_holdover_degradation_monotonicity() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!,
		1_000_000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	prov := TimesyncProviderRef{
		self:    unsafe { nil }
		poll_fn: law_dummy_poll
		name:    'law-noop'
	}
	enter_ns := u64(5_000_000_000)
	max_ns := u64(15_000_000_000)
	mut syncer := new_synchronizer(SyncConfig{
		protocol:           .ptp_v2
		domain:             .tai_ptp
		max_uncertainty_ns: u64(1_000_000_000)
		max_step_ns:        u64(1_000_000_000)
		holdover_enter_ns:  enter_ns
		max_holdover_ns:    max_ns
		clock:              clk
	}, prov)!
	defer {
		syncer.destroy()
	}

	s := TimeSample{
		protocol:        .ptp_v2
		domain:          .tai_ptp
		source_id:       'gm'
		t1_client_tx_ns: 1000
		t2_server_rx_ns: 1100
		t3_server_tx_ns: 1200
		t4_client_rx_ns: 1300
	}
	_ = syncer.ingest_sample(&s)!

	mut prev_rank := 0
	deltas := [u64(0), u64(4_999_999_999), u64(1), u64(10_000_000_000), u64(1)]
	defer {
		unsafe { deltas.free() }
	}
	for d in deltas {
		if d > 0 {
			mc.advance(d)!
		}
		st := syncer.status()!
		rank := match st.quality {
			.locked { 0 }
			.holdover { 1 }
			.degraded { 2 }
			else { -1 }
		}
		assert rank >= prev_rank
		prev_rank = rank
		if st.holdover_elapsed_ns < enter_ns {
			assert st.quality == .locked
			assert st.is_synchronized()
		} else if st.holdover_elapsed_ns <= max_ns {
			assert st.quality == .holdover
			assert st.is_synchronized()
		} else {
			assert st.quality == .degraded
			assert !st.is_synchronized()
		}
	}
}
