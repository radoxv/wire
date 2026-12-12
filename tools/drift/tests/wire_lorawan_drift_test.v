module main

import base.clock
import base.context as bctx
import base.errors
import drift_v
import observe
import time
import wire.lorawan
import x.json2

struct DriftLoraProvider {
mut:
	sess_status lorawan.SessionStatus
	fcnt_up     u32
	expires_at  i64
	rx_fcnt     u32
}

fn drift_lora_status(self voidptr, mut ctx bctx.Context, dev lorawan.DeviceRef) !lorawan.SessionInfo {
	_ = ctx
	p := unsafe { &DriftLoraProvider(self) }
	return lorawan.new_session_info(dev.dev_addr, p.sess_status, p.fcnt_up, 0, p.expires_at,
		'kms-ref-1')
}

fn drift_lora_uplink(self voidptr, mut ctx bctx.Context, dev lorawan.DeviceRef, fport u8, payload []u8, confirmed bool) !u32 {
	_ = ctx
	_ = dev
	_ = fport
	_ = payload
	_ = confirmed
	mut p := unsafe { &DriftLoraProvider(self) }
	p.fcnt_up++
	return p.fcnt_up
}

fn drift_lora_recv(self voidptr, mut ctx bctx.Context, dev lorawan.DeviceRef, max_payload int) !lorawan.Reading {
	_ = ctx
	_ = dev
	_ = max_payload
	p := unsafe { &DriftLoraProvider(self) }
	pay := [u8(0xaa)]
	defer {
		unsafe { pay.free() }
	}
	return lorawan.new_reading(5, p.rx_fcnt, pay, 1700000000, 1000, -70, 10, false)
}

fn make_lora_cfg(clk_ref observe.ClockRef) lorawan.ClientConfig {
	return lorawan.ClientConfig{
		device:     lorawan.DeviceRef{
			dev_eui:      0x0102030405060708
			join_eui:     0
			dev_addr:     0x26010001
			device_class: .class_a
		}
		duty_cycle: lorawan.DutyCycleConfig{
			region:             .eu868
			max_duty_cycle_ppm: 10_000
			window_ns:          u64(100_000_000_000)
			max_payload_bytes:  51
			max_airtime_ms:     1000
			max_history:        8
		}
		clock:      clk_ref
	}
}

fn run_lorawan_case(mut ctx drift_v.DriftContext, case_id string) ! {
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
	mut hex_out := ''
	observed_writes := []string{}

	match op {
		'lora_duty_cycle_window' {
			mut tr := lorawan.new_duty_cycle_tracker(lorawan.DutyCycleConfig{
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
			tr.record_tx(600, 1_000_000_000)!
			int_out = i64(tr.remaining_airtime_ms(1_000_000_000))
			int_sec = i64(tr.remaining_airtime_ms(101_000_000_000))
		}
		'lora_duty_cycle_exceeded_atomic' {
			mut tr := lorawan.new_duty_cycle_tracker(lorawan.DutyCycleConfig{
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
			tr.record_tx(600, 1_000_000_000)!
			if _ := tr.record_tx(401, 2_000_000_000) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(tr.remaining_airtime_ms(2_000_000_000))
		}
		'lora_region_cap_exceeded' {
			ppm := u32(ctx.when_int(case_id, 'int_input')!)
			if _ := lorawan.new_duty_cycle_tracker(lorawan.DutyCycleConfig{
				region:             .eu868
				max_duty_cycle_ppm: ppm
				window_ns:          u64(100_000_000_000)
				max_payload_bytes:  51
				max_airtime_ms:     800
				max_history:        4
			})
			{
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'lora_fport_zero_rejected', 'lora_fport_reserved_rejected' {
			fport := u8(ctx.when_int(case_id, 'int_input')!)
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1000)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			mut mock := DriftLoraProvider{
				sess_status: .active
				expires_at:  1700003600
			}
			mut client := lorawan.new_client(make_lora_cfg(clk_ref), lorawan.LorawanProviderRef{
				self:      &mock
				status_fn: drift_lora_status
				uplink_fn: drift_lora_uplink
				recv_fn:   drift_lora_recv
				name:      'drift-lora'
			})!
			defer {
				client.destroy()
			}
			mut bctx_val := bctx.background()
			defer {
				bctx_val.destroy()
			}
			pay := [u8(0x01)]
			defer {
				unsafe { pay.free() }
			}
			if _ := client.uplink(mut bctx_val, fport, pay, 100, false) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'lora_expired_session_rejected' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1000)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			mut mock := DriftLoraProvider{
				sess_status: .expired
				expires_at:  1699999999
			}
			mut client := lorawan.new_client(make_lora_cfg(clk_ref), lorawan.LorawanProviderRef{
				self:      &mock
				status_fn: drift_lora_status
				uplink_fn: drift_lora_uplink
				recv_fn:   drift_lora_recv
				name:      'drift-lora'
			})!
			defer {
				client.destroy()
			}
			mut bctx_val := bctx.background()
			defer {
				bctx_val.destroy()
			}
			pay := [u8(0x01)]
			defer {
				unsafe { pay.free() }
			}
			if _ := client.uplink(mut bctx_val, 10, pay, 100, false) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'lora_replay_fcnt_rejected' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1000)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			mut mock := DriftLoraProvider{
				sess_status: .active
				expires_at:  1700003600
				rx_fcnt:     10
			}
			mut client := lorawan.new_client(make_lora_cfg(clk_ref), lorawan.LorawanProviderRef{
				self:      &mock
				status_fn: drift_lora_status
				uplink_fn: drift_lora_uplink
				recv_fn:   drift_lora_recv
				name:      'drift-lora'
			})!
			defer {
				client.destroy()
			}
			mut bctx_val := bctx.background()
			defer {
				bctx_val.destroy()
			}
			mut r1 := client.receive_reading(mut bctx_val)!
			r1.destroy()
			if _ := client.receive_reading(mut bctx_val) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'lora_session_no_raw_keys' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1000)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			mut mock := DriftLoraProvider{
				sess_status: .active
				fcnt_up:     7
				expires_at:  1700003600
			}
			mut client := lorawan.new_client(make_lora_cfg(clk_ref), lorawan.LorawanProviderRef{
				self:      &mock
				status_fn: drift_lora_status
				uplink_fn: drift_lora_uplink
				recv_fn:   drift_lora_recv
				name:      'drift-lora'
			})!
			defer {
				client.destroy()
			}
			mut bctx_val := bctx.background()
			defer {
				bctx_val.destroy()
			}
			mut sess := client.status(mut bctx_val)!
			defer {
				sess.destroy()
			}
			bool_out = sess.exposes_raw_session_keys()
			int_out = i64(sess.fcnt_up)
		}
		'lora_rejoin_and_abp_ok' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1000)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			mut mock := DriftLoraProvider{
				sess_status: .active
				expires_at:  1700003600
				rx_fcnt:     10
			}
			mut client := lorawan.new_client(make_lora_cfg(clk_ref), lorawan.LorawanProviderRef{
				self:      &mock
				status_fn: drift_lora_status
				uplink_fn: drift_lora_uplink
				recv_fn:   drift_lora_recv
				name:      'drift-lora'
			})!
			defer {
				client.destroy()
			}
			mut bctx_val := bctx.background()
			defer {
				bctx_val.destroy()
			}
			mut r1 := client.receive_reading(mut bctx_val)!
			r1.destroy()
			client.reset_session_replay()
			mock.rx_fcnt = 1
			mut r2 := client.receive_reading(mut bctx_val)!
			defer {
				r2.destroy()
			}
			int_out = i64(r2.fcnt)
			bool_out = lorawan.is_regulatory_certified()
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
	obs_map['hex_output'] = json2.Any(hex_out)
	obs := json2.Any(obs_map).json_str()
	defer {
		unsafe {
			obs.free()
			if err_code != '' {
				err_code.free()
			}
			if text_out != '' {
				text_out.free()
			}
			if hex_out != '' {
				hex_out.free()
			}
		}
	}
	ctx.check_projection(case_id, obs)!
	if !ctx.in_mutation {
		payload := json2.decode[json2.Any](obs)!
		ctx.record_observation_with_writes(case_id, payload, observed_writes)
	}
}

fn test_wire_lorawan_contract() ! {
	cases := [
		'eu868-duty-cycle-exact-window-and-expiry',
		'duty-cycle-exceeded-fails-atomically',
		'regional-ppm-cap-enforced',
		'fport-zero-mac-rejected-for-app-uplink',
		'fport-reserved-224-rejected',
		'expired-session-blocks-uplink',
		'replay-frame-counter-rejected',
		'session-info-never-exposes-raw-keys',
		'rejoin-resets-replay-and-accepts-abp-zero-joineui',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'wire-lorawan'
		test:     'tools.drift.tests.wire_lorawan_drift_test#test_wire_lorawan_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_lorawan_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
