module modbus

import base.clock
import base.context as bctx
import base.errors
import math
import observe
import time

struct MockModbusProvider {
mut:
	regs      [4]u16
	ret_count int
	fail      bool
}

fn mock_read_regs(self voidptr, mut ctx bctx.Context, unit_id u8, fc FunctionCode, start_addr u16, quantity u16, mut dst []u16) !int {
	_ = ctx
	_ = unit_id
	_ = fc
	_ = start_addr
	mut st := unsafe { &MockModbusProvider(self) }
	if st.fail {
		return errors.new_literal(err_provider_failed, .unavailable, 'mock provider failure')
	}
	if st.ret_count >= 0 {
		return st.ret_count
	}
	for i in 0 .. int(quantity) {
		if i < 4 {
			dst[i] = st.regs[i]
		}
	}
	return int(quantity)
}

fn test_modbus_no_auth_and_enums() {
	assert !has_protocol_authentication()
	assert FunctionCode.unset.wire_code() == 0
	assert FunctionCode.read_coils.wire_code() == 0x01
	assert FunctionCode.read_discrete_inputs.wire_code() == 0x02
	assert FunctionCode.read_holding_registers.wire_code() == 0x03
	assert FunctionCode.read_input_registers.wire_code() == 0x04
	assert FunctionCode.write_single_coil.wire_code() == 0x05
	assert FunctionCode.write_single_register.wire_code() == 0x06
	assert FunctionCode.write_multiple_registers.wire_code() == 0x10

	assert RegisterKind.unset.register_count() == 0
	assert RegisterKind.u16_t.register_count() == 1
	assert RegisterKind.i16_t.register_count() == 1
	assert RegisterKind.u32_t.register_count() == 2
	assert RegisterKind.i32_t.register_count() == 2
	assert RegisterKind.f32_t.register_count() == 2
}

fn test_modbus_crc16_golden() {
	mut vec := '123456789'.bytes()
	defer {
		unsafe { vec.free() }
	}
	assert crc16_modbus(vec) == u16(0x4b37)
	assert crc16_modbus(vec) == u16(19255)
}

fn test_modbus_rtu_frame_roundtrip_and_errors() {
	mut pdu := [u8(0x03), 0x00, 0x0a, 0x00, 0x02]
	defer {
		unsafe { pdu.free() }
	}
	mut small := []u8{len: 7, init: u8(0x5a)}
	defer {
		unsafe { small.free() }
	}
	if _ := encode_rtu_frame_into(1, pdu, mut small) {
		assert false
	} else {
		assert errors.code_of(err) == err_buffer_too_small
		errors.destroy_error(err)
	}
	for b in small {
		assert b == u8(0x5a)
	}

	if _ := encode_rtu_frame_into(248, pdu, mut small) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_frame
		errors.destroy_error(err)
	}

	mut frame := []u8{len: 16}
	defer {
		unsafe { frame.free() }
	}
	n := encode_rtu_frame_into(17, pdu, mut frame) or {
		errors.destroy_error(err)
		assert false
		0
	}
	assert n == pdu.len + 3

	unit, decoded := decode_rtu_frame(frame[..n]) or {
		errors.destroy_error(err)
		assert false
		u8(0), []u8{}
	}
	assert unit == 17
	assert decoded == pdu

	frame[2] ^= u8(0x01)
	if _, _ := decode_rtu_frame(frame[..n]) {
		assert false
	} else {
		assert errors.code_of(err) == err_corrupt_crc
		errors.destroy_error(err)
	}

	mut short_frame := [u8(1), 2, 3]
	defer {
		unsafe { short_frame.free() }
	}
	if _, _ := decode_rtu_frame(short_frame) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_frame
		errors.destroy_error(err)
	}
}

fn test_modbus_tcp_mbap_roundtrip_and_errors() {
	mut pdu := [u8(0x04), 0x00, 0x01, 0x00, 0x01]
	defer {
		unsafe { pdu.free() }
	}
	mut small := []u8{len: 11, init: u8(0x33)}
	defer {
		unsafe { small.free() }
	}
	if _ := encode_tcp_mbap_into(0x1234, 255, pdu, mut small) {
		assert false
	} else {
		assert errors.code_of(err) == err_buffer_too_small
		errors.destroy_error(err)
	}
	for b in small {
		assert b == u8(0x33)
	}

	mut frame := []u8{len: 16}
	defer {
		unsafe { frame.free() }
	}
	n := encode_tcp_mbap_into(0x1234, 255, pdu, mut frame) or {
		errors.destroy_error(err)
		assert false
		0
	}
	assert n == mbap_header_bytes + pdu.len
	tx_id, unit_id, decoded := decode_tcp_mbap(frame[..n]) or {
		errors.destroy_error(err)
		assert false
		u16(0), u8(0), []u8{}
	}
	assert tx_id == 0x1234
	assert unit_id == 255
	assert decoded == pdu

	frame[3] = 1
	if _, _, _ := decode_tcp_mbap(frame[..n]) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_frame
		errors.destroy_error(err)
	}
	frame[3] = 0
	frame[5] = 99
	if _, _, _ := decode_tcp_mbap(frame[..n]) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_frame
		errors.destroy_error(err)
	}
}

fn test_modbus_read_registers_pdu() {
	mut dst := []u8{len: 5}
	defer {
		unsafe { dst.free() }
	}
	n := encode_read_registers_pdu_into(.read_holding_registers, 100, max_read_registers, mut dst) or {
		errors.destroy_error(err)
		assert false
		0
	}
	assert n == 5
	assert dst[0] == 0x03
	assert dst[1] == 0
	assert dst[2] == 100
	assert dst[3] == 0
	assert dst[4] == 125

	if _ := encode_read_registers_pdu_into(.read_holding_registers, 0, 126, mut dst) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_quantity
		errors.destroy_error(err)
	}
	if _ := encode_read_registers_pdu_into(.read_input_registers, 65535, 2, mut dst) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_quantity
		errors.destroy_error(err)
	}
	if _ := encode_read_registers_pdu_into(.write_single_coil, 0, 1, mut dst) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
}

fn test_modbus_register_map_and_decode() {
	nan_spec := RegisterSpec{
		name:       'temp'
		address:    0
		kind:       .u16_t
		word_order: .big_word
		scale:      math.nan()
		offset:     0.0
		unit:       'C'
	}
	if _ := nan_spec.validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_non_finite
		errors.destroy_error(err)
	}

	overflow_spec := RegisterSpec{
		name:       'ovf'
		address:    0xffff
		kind:       .u32_t
		word_order: .big_word
		scale:      1.0
		offset:     0.0
		unit:       'V'
	}
	if _ := overflow_spec.validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	mut overlap_specs := [
		RegisterSpec{
			name:       'a'
			address:    10
			kind:       .u32_t
			word_order: .big_word
			scale:      1.0
			offset:     0.0
			unit:       'W'
		},
		RegisterSpec{
			name:       'b'
			address:    11
			kind:       .u16_t
			word_order: .big_word
			scale:      1.0
			offset:     0.0
			unit:       'W'
		},
	]
	defer {
		unsafe { overlap_specs.free() }
	}
	if _ := new_register_map(1, overlap_specs, 8) {
		assert false
	} else {
		assert errors.code_of(err) == err_address_overlap
		errors.destroy_error(err)
	}

	mut specs := [
		RegisterSpec{
			name:       'abcd'
			address:    0
			kind:       .u32_t
			word_order: .big_word
			scale:      1.0
			offset:     0.0
			unit:       'raw'
		},
		RegisterSpec{
			name:       'cdab'
			address:    2
			kind:       .u32_t
			word_order: .little_word
			scale:      1.0
			offset:     0.0
			unit:       'raw'
		},
		RegisterSpec{
			name:       'temp'
			address:    4
			kind:       .u16_t
			word_order: .big_word
			scale:      0.1
			offset:     0.0
			unit:       'C'
		},
		RegisterSpec{
			name:       'neg_i16'
			address:    5
			kind:       .i16_t
			word_order: .big_word
			scale:      1.0
			offset:     0.0
			unit:       'A'
		},
		RegisterSpec{
			name:       'flt'
			address:    6
			kind:       .f32_t
			word_order: .big_word
			scale:      1.0
			offset:     0.0
			unit:       'Hz'
		},
	]
	defer {
		unsafe { specs.free() }
	}
	mut rmap := new_register_map(1, specs, 8) or {
		errors.destroy_error(err)
		assert false
		RegisterMap{}
	}
	defer {
		rmap.destroy()
	}
	assert rmap.version() == 1
	assert rmap.len() == 5

	mut regs_abcd := [u16(0x1234), 0x5678]
	defer {
		unsafe { regs_abcd.free() }
	}
	mut v_abcd := decode_register_value(&rmap, 'abcd', regs_abcd, .valid) or {
		errors.destroy_error(err)
		assert false
		RegisterValue{}
	}
	defer {
		v_abcd.destroy()
	}
	assert v_abcd.raw_u32 == u32(0x12345678)
	assert i64(v_abcd.scaled) == 305419896

	mut regs_cdab := [u16(0x5678), 0x1234]
	defer {
		unsafe { regs_cdab.free() }
	}
	mut v_cdab := decode_register_value(&rmap, 'cdab', regs_cdab, .valid) or {
		errors.destroy_error(err)
		assert false
		RegisterValue{}
	}
	defer {
		v_cdab.destroy()
	}
	assert v_cdab.raw_u32 == u32(0x12345678)

	mut regs_temp := [u16(255)]
	defer {
		unsafe { regs_temp.free() }
	}
	mut v_temp := decode_register_value(&rmap, 'temp', regs_temp, .valid) or {
		errors.destroy_error(err)
		assert false
		RegisterValue{}
	}
	defer {
		v_temp.destroy()
	}
	assert math.abs(v_temp.scaled - 25.5) < 1e-9

	mut regs_neg := [u16(0xffff)]
	defer {
		unsafe { regs_neg.free() }
	}
	mut v_neg := decode_register_value(&rmap, 'neg_i16', regs_neg, .valid) or {
		errors.destroy_error(err)
		assert false
		RegisterValue{}
	}
	defer {
		v_neg.destroy()
	}
	assert v_neg.scaled == -1.0

	mut regs_nan := [u16(0x7fc0), 0x0000]
	defer {
		unsafe { regs_nan.free() }
	}
	if mut v_nan := decode_register_value(&rmap, 'flt', regs_nan, .valid) {
		v_nan.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_non_finite
		errors.destroy_error(err)
	}
}

fn test_modbus_client_read_and_lifecycle() {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual) or {
		errors.destroy_error(err)
		assert false
		clock.Timestamp{}
	}, 0) or {
		errors.destroy_error(err)
		assert false
		clock.ManualClock{}
	}
	defer {
		mc.destroy()
	}
	clk_ref := observe.manual_clock_ref(mc) or {
		errors.destroy_error(err)
		assert false
		observe.ClockRef{}
	}

	mut state := MockModbusProvider{
		regs:      [u16(255), 0, 0, 0]!
		ret_count: -1
	}
	provider := ModbusProviderRef{
		self:         &state
		read_regs_fn: mock_read_regs
		name:         'mock-modbus'
	}

	bad_rtu := ClientConfig{
		transport_mode: .rtu_serial
		unit_id:        255
		read_fc:        .read_holding_registers
		clock:          clk_ref
	}
	if _ := bad_rtu.validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	tcp_cfg := ClientConfig{
		transport_mode: .tcp_mbap
		unit_id:        255
		read_fc:        .read_holding_registers
		clock:          clk_ref
	}
	mut client := new_client(tcp_cfg, provider) or {
		errors.destroy_error(err)
		assert false
		Client{}
	}
	defer {
		client.destroy()
	}
	assert !client.has_protocol_authentication()

	mut specs := [
		RegisterSpec{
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
	mut rmap := new_register_map(1, specs, 4) or {
		errors.destroy_error(err)
		assert false
		RegisterMap{}
	}
	defer {
		rmap.destroy()
	}

	mut ctx := bctx.background()
	mut val := client.read_register(mut ctx, &rmap, 'temp') or {
		errors.destroy_error(err)
		assert false
		RegisterValue{}
	}
	defer {
		val.destroy()
	}
	assert val.raw_u32 == 255
	assert math.abs(val.scaled - 25.5) < 1e-9

	mut c_ctx, mut cancel := bctx.with_cancel_bounded(mut ctx, 4, 4) or {
		errors.destroy_error(err)
		assert false
		bctx.Context{}, bctx.Cancel{}
	}
	defer {
		cancel.close()
		c_ctx.destroy()
	}
	cancel.cancel()
	if mut v2 := client.read_register(mut c_ctx, &rmap, 'temp') {
		v2.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_canceled
		errors.destroy_error(err)
	}

	state.fail = true
	if mut v3 := client.read_register(mut ctx, &rmap, 'temp') {
		v3.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_provider_failed
		errors.destroy_error(err)
	}
	diag := client.diagnostics()
	assert diag.requests_total == 2
	assert diag.errors_total == 1

	client.destroy()
	client.destroy()
}

fn test_modbus_nil_register_map_fails_closed() ! {
	mut regs := [u16(1)]
	defer {
		unsafe { regs.free() }
	}
	if mut v := decode_register_value(unsafe { nil }, 'temp', regs, .valid) {
		v.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 0)!
	defer {
		mc.destroy()
	}
	clk_ref := observe.manual_clock_ref(mc)!
	mut state := MockModbusProvider{
		regs:      [u16(1), 0, 0, 0]!
		ret_count: -1
	}
	mut client := new_client(ClientConfig{
		transport_mode: .tcp_mbap
		unit_id:        1
		read_fc:        .read_holding_registers
		clock:          clk_ref
	}, ModbusProviderRef{
		self:         &state
		read_regs_fn: mock_read_regs
		name:         'mock-modbus-nil'
	})!
	defer {
		client.destroy()
	}
	mut ctx := bctx.background()
	if mut v := client.read_register(mut ctx, unsafe { nil }, 'temp') {
		v.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
}
