module main

import base.clock
import base.context as bctx
import base.errors
import drift_v
import observe
import time
import wire.can
import x.json2

struct DriftCanProvider {
	bus_state can.BusErrorState
}

fn drift_can_send(self voidptr, mut ctx bctx.Context, frame &can.Frame) ! {
	_ = self
	_ = ctx
	_ = frame
}

fn drift_can_recv(self voidptr, mut ctx bctx.Context) !can.Frame {
	_ = self
	_ = ctx
	mut empty := []u8{}
	return can.new_frame(.classic_std_11, 0x100, false, false, false, empty, 1)
}

fn drift_can_status(self voidptr) !can.BusStatus {
	st := unsafe { &DriftCanProvider(self) }
	return can.BusStatus{
		state:          st.bus_state
		tx_error_count: if st.bus_state == .bus_off { u16(256) } else { u16(0) }
		rx_error_count: 0
		dropped_frames: 0
		quality:        .valid
	}
}

fn run_can_case(mut ctx drift_v.DriftContext, case_id string) ! {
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
		'can_fd_dlc_bijection' {
			dlc12 := can.dlc_from_len(12, true)!
			len15 := can.data_len_from_dlc(15, true)!
			int_out = i64(dlc12)
			int_sec = i64(len15)
		}
		'can_fd_invalid_len' {
			n := int(ctx.when_int(case_id, 'int_input')!)
			if _ := can.dlc_from_len(n, true) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'can_std_id_overflow' {
			id := u32(ctx.when_int(case_id, 'int_input')!)
			mut empty := []u8{}
			if mut f := can.new_frame(.classic_std_11, id, false, false, false, empty, 1) {
				f.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'can_fd_rtr_rejected' {
			mut empty := []u8{}
			if mut f := can.new_frame(.fd_std_11, 0x100, true, false, false, empty, 1) {
				f.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'can_error_state_thresholds' {
			st := can.classify_bus_error_state(256, 0)
			status = match st {
				.bus_off { 'bus_off' }
				.error_passive { 'error_passive' }
				.error_active { 'error_active' }
				.unset { 'unset' }
			}
			bool_out = can.classify_bus_error_state(127, 127) == .error_active
				&& can.classify_bus_error_state(128, 0) == .error_passive
		}
		'can_canopen_cob_id' {
			nid := u8(ctx.when_int(case_id, 'int_input')!)
			node := can.NodeRef{
				node_id:        nid
				profile_number: 401
				vendor_id:      1
			}
			int_out = i64(node.cob_id(.pdo1_tx)!)
			int_sec = i64(node.cob_id(.heartbeat)!)
		}
		'can_classic_bus_rejects_fd' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 0)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			prov := DriftCanProvider{
				bus_state: .error_active
			}
			mut bus := can.new_bus(can.BusConfig{
				bitrate_bps: 500000
				enable_fd:   false
				clock:       clk_ref
			}, can.CanProviderRef{
				self:        &prov
				send_fn:     drift_can_send
				recv_fn:     drift_can_recv
				status_fn:   drift_can_status
				supports_fd: false
				name:        'drift-can'
			})!
			defer {
				bus.destroy()
			}
			mut fd_data := []u8{len: 12, init: u8(0x01)}
			defer {
				unsafe { fd_data.free() }
			}
			mut fd_frame := can.new_frame(.fd_std_11, 0x100, false, true, false, fd_data, 1)!
			defer {
				fd_frame.destroy()
			}
			mut bctx_bg := bctx.background()
			if _ := bus.send(mut bctx_bg, &fd_frame) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'can_bus_off_and_safety_predicate' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 0)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			prov := DriftCanProvider{
				bus_state: .bus_off
			}
			mut bus := can.new_bus(can.BusConfig{
				bitrate_bps: 500000
				enable_fd:   false
				clock:       clk_ref
			}, can.CanProviderRef{
				self:        &prov
				send_fn:     drift_can_send
				recv_fn:     drift_can_recv
				status_fn:   drift_can_status
				supports_fd: false
				name:        'drift-can'
			})!
			defer {
				bus.destroy()
			}
			mut empty := []u8{}
			mut cls_frame := can.new_frame(.classic_std_11, 0x100, false, false, false, empty, 1)!
			defer {
				cls_frame.destroy()
			}
			mut bctx_bg := bctx.background()
			if _ := bus.send(mut bctx_bg, &cls_frame) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			bool_out = bus.is_safety_certified() || can.is_safety_certified()
		}
		'can_rtr_dlc_and_sync_emcy' {
			nid := u8(ctx.when_int(case_id, 'int_input')!)
			mut rtr := can.new_rtr_frame(.classic_std_11, 0x200, 5, 1)!
			defer {
				rtr.destroy()
			}
			_ = rtr.dlc_code()!
			node := can.NodeRef{
				node_id:        nid
				profile_number: 401
				vendor_id:      1
			}
			int_out = i64(node.cob_id(.sync)!)
			int_sec = i64(node.cob_id(.emcy)!)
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

fn test_wire_can_contract() ! {
	cases := [
		'fd-dlc-bijection-12-and-64-bytes',
		'fd-rejects-non-iso-length-15',
		'std-11bit-rejects-id-above-0x7ff',
		'fd-frame-rejects-rtr-flag',
		'bus-error-state-iso-thresholds',
		'canopen-node-cob-id-and-bounds',
		'bus-rejects-fd-frame-on-classic-bus',
		'bus-send-blocked-when-bus-off-and-safety-false',
		'classic-rtr-frame-and-split-sync-emcy-cob-ids',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'wire-can'
		test:     'tools.drift.tests.wire_can_drift_test#test_wire_can_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_can_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
