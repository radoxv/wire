module main

import base.clock
import base.context as bctx
import base.errors
import drift_v
import math
import observe
import time
import wire.modbus
import x.json2

struct DriftModbusProvider {
	reg_val u16
}

fn drift_read_regs(self voidptr, mut ctx bctx.Context, unit_id u8, fc modbus.FunctionCode, start_addr u16, quantity u16, mut dst []u16) !int {
	_ = ctx
	_ = unit_id
	_ = fc
	_ = start_addr
	st := unsafe { &DriftModbusProvider(self) }
	if quantity > 0 && dst.len > 0 {
		dst[0] = st.reg_val
	}
	return int(quantity)
}

fn format_scaled_1dp(val f64) string {
	tenths := i64(math.round(val * 10.0))
	whole := tenths / 10
	frac := if tenths < 0 { -(tenths % 10) } else { tenths % 10 }
	return '${whole}.${frac}'
}

fn run_modbus_case(mut ctx drift_v.DriftContext, case_id string) ! {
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
		'modbus_crc16_golden' {
			arg := ctx.when_str(case_id, 'text_arg')!
			mut bytes := arg.bytes()
			defer {
				unsafe { bytes.free() }
			}
			int_out = i64(modbus.crc16_modbus(bytes))
		}
		'modbus_rtu_roundtrip_and_corrupt' {
			mut pdu := [u8(0x03), 0x00, 0x01, 0x00, 0x02]
			mut frame := []u8{len: 16}
			defer {
				unsafe {
					pdu.free()
					frame.free()
				}
			}
			n := modbus.encode_rtu_frame_into(1, pdu, mut frame)!
			unit, dec := modbus.decode_rtu_frame(frame[..n])!
			bool_out = unit == 1 && dec == pdu
			frame[2] ^= u8(0x01)
			if _, _ := modbus.decode_rtu_frame(frame[..n]) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'modbus_tcp_mbap_roundtrip_and_bad_proto' {
			mut pdu := [u8(0x04), 0x00, 0x00, 0x00, 0x01]
			mut frame := []u8{len: 16}
			defer {
				unsafe {
					pdu.free()
					frame.free()
				}
			}
			n := modbus.encode_tcp_mbap_into(42, 1, pdu, mut frame)!
			tx, unit, dec := modbus.decode_tcp_mbap(frame[..n])!
			bool_out = tx == 42 && unit == 1 && dec == pdu
			frame[3] = 1
			if _, _, _ := modbus.decode_tcp_mbap(frame[..n]) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'modbus_pdu_quantity_overflow' {
			qty := u16(ctx.when_int(case_id, 'int_input')!)
			mut dst := []u8{len: 5}
			defer {
				unsafe { dst.free() }
			}
			if _ := modbus.encode_read_registers_pdu_into(.read_holding_registers, 0, qty, mut dst) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'modbus_map_overlap_rejected' {
			mut specs := [
				modbus.RegisterSpec{
					name:       'a'
					address:    10
					kind:       .u32_t
					word_order: .big_word
					scale:      1.0
					offset:     0.0
					unit:       'V'
				},
				modbus.RegisterSpec{
					name:       'b'
					address:    11
					kind:       .u16_t
					word_order: .big_word
					scale:      1.0
					offset:     0.0
					unit:       'V'
				},
			]
			defer {
				unsafe { specs.free() }
			}
			if mut m := modbus.new_register_map(1, specs, 8) {
				m.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'modbus_decode_word_orders' {
			mut specs := [
				modbus.RegisterSpec{
					name:       'abcd'
					address:    0
					kind:       .u32_t
					word_order: .big_word
					scale:      1.0
					offset:     0.0
					unit:       'raw'
				},
				modbus.RegisterSpec{
					name:       'cdab'
					address:    2
					kind:       .u32_t
					word_order: .little_word
					scale:      1.0
					offset:     0.0
					unit:       'raw'
				},
			]
			defer {
				unsafe { specs.free() }
			}
			mut rmap := modbus.new_register_map(1, specs, 4)!
			defer {
				rmap.destroy()
			}
			mut r_abcd := [u16(0x1234), 0x5678]
			mut r_cdab := [u16(0x5678), 0x1234]
			defer {
				unsafe {
					r_abcd.free()
					r_cdab.free()
				}
			}
			mut v1 := modbus.decode_register_value(&rmap, 'abcd', r_abcd, .valid)!
			defer {
				v1.destroy()
			}
			mut v2 := modbus.decode_register_value(&rmap, 'cdab', r_cdab, .valid)!
			defer {
				v2.destroy()
			}
			int_out = i64(v1.raw_u32)
			int_sec = i64(v2.raw_u32)
		}
		'modbus_nan_scale_rejected' {
			spec := modbus.RegisterSpec{
				name:       'bad'
				address:    0
				kind:       .u16_t
				word_order: .big_word
				scale:      math.nan()
				offset:     0.0
				unit:       'C'
			}
			if _ := spec.validate() {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'modbus_client_read_and_no_auth' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 0)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			prov_state := DriftModbusProvider{
				reg_val: 1
			}
			mut client := modbus.new_client(modbus.ClientConfig{
				transport_mode: .rtu_serial
				unit_id:        1
				read_fc:        .read_holding_registers
				clock:          clk_ref
			}, modbus.ModbusProviderRef{
				self:         &prov_state
				read_regs_fn: drift_read_regs
				name:         'drift-modbus'
			})!
			defer {
				client.destroy()
			}
			mut specs := [
				modbus.RegisterSpec{
					name:       'flag'
					address:    0
					kind:       .u16_t
					word_order: .big_word
					scale:      1.0
					offset:     0.0
					unit:       'bit'
				},
			]
			defer {
				unsafe { specs.free() }
			}
			mut rmap := modbus.new_register_map(1, specs, 4)!
			defer {
				rmap.destroy()
			}
			mut bctx_bg := bctx.background()
			mut val := client.read_register(mut bctx_bg, &rmap, 'flag')!
			defer {
				val.destroy()
			}
			int_out = i64(val.raw_u32)
			bool_out = client.has_protocol_authentication() || modbus.has_protocol_authentication()
		}
		'modbus_scaled_and_tcp_255' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 0)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			prov_state := DriftModbusProvider{
				reg_val: 255
			}
			mut client := modbus.new_client(modbus.ClientConfig{
				transport_mode: .tcp_mbap
				unit_id:        255
				read_fc:        .read_holding_registers
				clock:          clk_ref
			}, modbus.ModbusProviderRef{
				self:         &prov_state
				read_regs_fn: drift_read_regs
				name:         'drift-modbus-tcp'
			})!
			defer {
				client.destroy()
			}
			mut specs := [
				modbus.RegisterSpec{
					name:       'temp'
					address:    0
					kind:       .u16_t
					word_order: .big_word
					scale:      0.1
					offset:     0.0
					unit:       'C'
				},
			]
			defer {
				unsafe { specs.free() }
			}
			mut rmap := modbus.new_register_map(1, specs, 4)!
			defer {
				rmap.destroy()
			}
			mut bctx_bg := bctx.background()
			mut val := client.read_register(mut bctx_bg, &rmap, 'temp')!
			defer {
				val.destroy()
			}
			int_out = i64(val.raw_u32)
			text_out = format_scaled_1dp(val.scaled)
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

fn test_wire_modbus_contract() ! {
	cases := [
		'crc16-modbus-standard-golden-vector',
		'rtu-frame-roundtrip-and-bitflip-rejected',
		'tcp-mbap-roundtrip-and-bad-protocol-id',
		'read-registers-pdu-enforces-max-125',
		'register-map-rejects-overlapping-32bit-span',
		'register-map-decodes-abcd-and-cdab-scaled',
		'register-spec-rejects-nan-scale',
		'client-read-and-honest-no-auth-predicate',
		'scaled-value-nonidentity-and-tcp-unit-255',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'wire-modbus'
		test:     'tools.drift.tests.wire_modbus_drift_test#test_wire_modbus_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_modbus_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
