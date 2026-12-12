module lorawan

import base.clock
import base.context as bctx
import base.errors
import observe
import time

struct MockLoraProvider {
mut:
	session_status SessionStatus
	expires_at     i64
	next_fcnt_up   u32
	rx_reading     Reading
	has_rx         bool
	uplink_calls   int
}

fn mock_lora_status(self voidptr, mut ctx bctx.Context, dev DeviceRef) !SessionInfo {
	_ = ctx
	m := unsafe { &MockLoraProvider(self) }
	return new_session_info(dev.dev_addr, m.session_status, m.next_fcnt_up, 0, m.expires_at,
		'kms-key-1')
}

fn mock_lora_uplink(self voidptr, mut ctx bctx.Context, dev DeviceRef, fport u8, payload []u8, confirmed bool) !u32 {
	_ = ctx
	_ = dev
	_ = fport
	_ = payload
	_ = confirmed
	mut m := unsafe { &MockLoraProvider(self) }
	m.uplink_calls++
	m.next_fcnt_up++
	return m.next_fcnt_up
}

fn mock_lora_recv(self voidptr, mut ctx bctx.Context, dev DeviceRef, max_payload int) !Reading {
	_ = ctx
	_ = dev
	_ = max_payload
	m := unsafe { &MockLoraProvider(self) }
	return new_reading(m.rx_reading.fport, m.rx_reading.fcnt, m.rx_reading.payload, m.rx_reading.acquired_at_unix_sec,
		m.rx_reading.observed_mono_ns, m.rx_reading.rssi_dbm, m.rx_reading.snr_quarter_db,
		m.rx_reading.confirmed)
}

fn test_duty_cycle_tracker_and_expiry() ! {
	assert !is_regulatory_certified()
	assert max_regional_duty_cycle_ppm(.unset) == 0
	assert max_regional_duty_cycle_ppm(.eu868) == 100_000

	// Over regional ppm rejected
	if _ := new_duty_cycle_tracker(DutyCycleConfig{
		region:             .eu868
		max_duty_cycle_ppm: 150_000
		window_ns:          u64(100_000_000_000)
		max_payload_bytes:  51
		max_airtime_ms:     1000
		max_history:        8
	})
	{
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	// 100s window at 1% (10_000 ppm) => budget = 100_000 ms * 10_000 / 1_000_000 = 1000 ms
	mut tr := new_duty_cycle_tracker(DutyCycleConfig{
		region:             .eu868
		max_duty_cycle_ppm: 10_000
		window_ns:          u64(100_000_000_000)
		max_payload_bytes:  51
		max_airtime_ms:     800
		max_history:        4
	})!
	defer {
		tr.destroy()
	}
	assert tr.remaining_airtime_ms(0) == 1000
	tr.record_tx(600, 1_000_000_000)!
	assert tr.remaining_airtime_ms(1_000_000_000) == 400
	if _ := tr.record_tx(401, 2_000_000_000) {
		assert false
	} else {
		assert errors.code_of(err) == err_duty_cycle_exceeded
		errors.destroy_error(err)
	}
	assert tr.remaining_airtime_ms(2_000_000_000) == 400
	// After window_ns elapses, first tx expires
	assert tr.remaining_airtime_ms(101_000_000_000) == 1000
	tr.destroy()
	tr.destroy()
}

fn run_client_uplink_fport_session_and_replay(mut mc clock.ManualClock, mut mock MockLoraProvider, mut client Client, mut ctx bctx.Context) ! {
	mut sess := client.status(mut ctx)!
	assert !sess.exposes_raw_session_keys()
	sess.destroy()

	payload := [u8(0xde), 0xad]
	defer {
		unsafe { payload.free() }
	}
	// FPort 0 (MAC) and 224 (reserved) rejected
	if _ := client.uplink(mut ctx, 0, payload, 100, false) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_fport
		errors.destroy_error(err)
	}
	if _ := client.uplink(mut ctx, 224, payload, 100, false) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_fport
		errors.destroy_error(err)
	}

	fcnt := client.uplink(mut ctx, 10, payload, 400, true)!
	assert fcnt == 1
	assert client.remaining_airtime_ms() or {
		assert false
		u64(0)
	} == 600

	// Expired session blocks uplink
	mock.session_status = .expired
	if _ := client.uplink(mut ctx, 10, payload, 100, false) {
		assert false
	} else {
		assert errors.code_of(err) == err_session_inactive
		errors.destroy_error(err)
	}
	mock.session_status = .active

	// Replay detection on receive_reading
	rx_pay := [u8(0x11), 0x22]
	defer {
		unsafe { rx_pay.free() }
	}
	mock.rx_reading = Reading{
		fport:                5
		fcnt:                 10
		payload:              rx_pay
		acquired_at_unix_sec: 1700000000
		observed_mono_ns:     1_000_000_000
		rssi_dbm:             -80
		snr_quarter_db:       20
	}
	mut r1 := client.receive_reading(mut ctx)!
	r1.destroy()

	// Same fcnt rejected as replay
	if _ := client.receive_reading(mut ctx) {
		assert false
	} else {
		assert errors.code_of(err) == err_replay_detected
		errors.destroy_error(err)
	}

	// Rejoin resets replay counter
	client.reset_session_replay()
	mock.rx_reading = Reading{
		fport:                5
		fcnt:                 1
		payload:              rx_pay
		acquired_at_unix_sec: 1700000001
		observed_mono_ns:     1_000_000_000
		rssi_dbm:             -80
		snr_quarter_db:       20
	}
	mut r2 := client.receive_reading(mut ctx)!
	assert r2.fcnt == 1
	r2.destroy()

	client.destroy()
	client.destroy()
	if _ := client.remaining_airtime_ms() {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
	_ = mc
}

fn test_client_uplink_fport_session_and_replay() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 1_000_000_000)!
	clk_ref := observe.manual_clock_ref(mc)!

	dev := DeviceRef{
		dev_eui:      0x0102030405060708
		join_eui:     0
		dev_addr:     0x26011234
		device_class: .class_a
	}
	dev.validate()!

	mut mock := MockLoraProvider{
		session_status: .active
		expires_at:     1700003600
	}
	prov := LorawanProviderRef{
		self:      &mock
		status_fn: mock_lora_status
		uplink_fn: mock_lora_uplink
		recv_fn:   mock_lora_recv
		name:      'mock-lora'
	}
	cfg := ClientConfig{
		device:     dev
		duty_cycle: DutyCycleConfig{
			region:             .eu868
			max_duty_cycle_ppm: 10_000
			window_ns:          u64(100_000_000_000)
			max_payload_bytes:  51
			max_airtime_ms:     1000
			max_history:        8
		}
		clock:      clk_ref
	}

	mut client := new_client(cfg, prov)!
	mut ctx := bctx.background()
	run_client_uplink_fport_session_and_replay(mut mc, mut mock, mut client, mut ctx) or {
		ctx.destroy()
		client.destroy()
		mc.destroy()
		return err
	}
	ctx.destroy()
	client.destroy()
	mc.destroy()
}

fn run_duty_cycle_full_history_backward_ts_and_reset_replay(mut mock MockLoraProvider, mut client Client, mut ctx bctx.Context) ! {
	payload := [u8(0x01), 0x02]
	defer {
		unsafe { payload.free() }
	}
	// Fill max_history = 2 with small airtime (10ms each, budget 1000ms)
	_ = client.uplink(mut ctx, 10, payload, 10, false)!
	_ = client.uplink(mut ctx, 10, payload, 10, false)!
	assert mock.uplink_calls == 2
	assert !client.tracker.can_transmit(10, 10_000_000_000)

	// 3rd uplink must be rejected BEFORE calling uplink_fn
	if _ := client.uplink(mut ctx, 10, payload, 10, false) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	assert mock.uplink_calls == 2

	// reset_session_replay properly resets replay state under lock
	rx_pay := [u8(0xaa)]
	defer {
		unsafe { rx_pay.free() }
	}
	mock.rx_reading = Reading{
		fport:                5
		fcnt:                 42
		payload:              rx_pay
		acquired_at_unix_sec: 1700000000
		observed_mono_ns:     10_000_000_000
	}
	mut r1 := client.receive_reading(mut ctx)!
	r1.destroy()
	client.reset_session_replay()
	mock.rx_reading = Reading{
		fport:                5
		fcnt:                 1
		payload:              rx_pay
		acquired_at_unix_sec: 1700000001
		observed_mono_ns:     10_000_000_000
	}
	mut r2 := client.receive_reading(mut ctx)!
	assert r2.fcnt == 1
	r2.destroy()
}

fn test_duty_cycle_backward_ts() ! {
	mut tr := new_duty_cycle_tracker(DutyCycleConfig{
		region:             .eu868
		max_duty_cycle_ppm: 10_000
		window_ns:          u64(100_000_000_000)
		max_payload_bytes:  51
		max_airtime_ms:     1000
		max_history:        2
	})!
	defer {
		tr.destroy()
	}
	tr.record_tx(10, 5_000_000_000)!
	assert !tr.can_transmit(10, 4_000_000_000)
	if _ := tr.record_tx(10, 4_000_000_000) {
		assert false
	} else {
		assert errors.code_of(err) == err_duty_cycle_exceeded
		errors.destroy_error(err)
	}
}

fn test_duty_cycle_full_history_backward_ts_and_reset_replay() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 10_000_000_000)!
	clk_ref := observe.manual_clock_ref(mc)!
	dev := DeviceRef{
		dev_eui:      0x0102030405060709
		join_eui:     0
		dev_addr:     0x26011235
		device_class: .class_a
	}
	mut mock := MockLoraProvider{
		session_status: .active
		expires_at:     1700003600
	}
	prov := LorawanProviderRef{
		self:      &mock
		status_fn: mock_lora_status
		uplink_fn: mock_lora_uplink
		recv_fn:   mock_lora_recv
		name:      'mock-lora'
	}
	cfg := ClientConfig{
		device:     dev
		duty_cycle: DutyCycleConfig{
			region:             .eu868
			max_duty_cycle_ppm: 10_000
			window_ns:          u64(100_000_000_000)
			max_payload_bytes:  51
			max_airtime_ms:     1000
			max_history:        2
		}
		clock:      clk_ref
	}
	mut client := new_client(cfg, prov)!
	mut ctx := bctx.background()
	run_duty_cycle_full_history_backward_ts_and_reset_replay(mut mock, mut client, mut ctx) or {
		ctx.destroy()
		client.destroy()
		mc.destroy()
		return err
	}
	ctx.destroy()
	client.destroy()
	mc.destroy()
}
