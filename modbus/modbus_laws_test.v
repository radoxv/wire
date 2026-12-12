module modbus

import base.errors
import math

fn oracle_xorshift64(state u64) u64 {
	mut x := state
	x ^= x << 13
	x ^= x >> 7
	x ^= x << 17
	return x
}

fn oracle_crc16_modbus(data []u8) u16 {
	mut crc := u16(0xffff)
	for b in data {
		crc ^= u16(b)
		for _ in 0 .. 8 {
			if (crc & 1) != 0 {
				crc = (crc >> 1) ^ u16(0xa001)
			} else {
				crc >>= 1
			}
		}
	}
	return crc
}

fn test_law_crc16_and_rtu_roundtrip_and_bitflip() {
	mut rng := u64(0x9e3779b97f4a7c15)
	mut buf := []u8{len: max_pdu_bytes + 8}
	defer {
		unsafe { buf.free() }
	}
	mut pdu := []u8{len: max_pdu_bytes}
	defer {
		unsafe { pdu.free() }
	}

	for iter in 0 .. 48 {
		rng = oracle_xorshift64(rng)
		pdu_len := 1 + int(rng % u64(max_pdu_bytes))
		unit_id := u8((rng >> 8) % 248)
		for i in 0 .. pdu_len {
			rng = oracle_xorshift64(rng)
			pdu[i] = u8(rng & u64(0xff))
		}
		assert crc16_modbus(pdu[..pdu_len]) == oracle_crc16_modbus(pdu[..pdu_len])

		n := encode_rtu_frame_into(unit_id, pdu[..pdu_len], mut buf) or {
			errors.destroy_error(err)
			assert false
			0
		}
		got_unit, got_pdu := decode_rtu_frame(buf[..n]) or {
			errors.destroy_error(err)
			assert false
			u8(0), []u8{}
		}
		assert got_unit == unit_id
		assert got_pdu == pdu[..pdu_len]

		// Flip a deterministic bit in header, PDU, or CRC and verify rejection.
		byte_idx := int((rng >> 16) % u64(n))
		bit_mask := u8(1) << u8(iter % 8)
		buf[byte_idx] ^= bit_mask
		if _, _ := decode_rtu_frame(buf[..n]) {
			assert false
		} else {
			code := errors.code_of(err)
			assert code == err_corrupt_crc || code == err_invalid_frame
			errors.destroy_error(err)
		}
	}
}

fn test_law_tcp_mbap_roundtrip_and_tamper() {
	mut rng := u64(0x123456789abcdef1)
	mut buf := []u8{len: mbap_header_bytes + max_pdu_bytes}
	defer {
		unsafe { buf.free() }
	}
	mut pdu := []u8{len: max_pdu_bytes}
	defer {
		unsafe { pdu.free() }
	}

	for _ in 0 .. 48 {
		rng = oracle_xorshift64(rng)
		pdu_len := 1 + int(rng % u64(max_pdu_bytes))
		tx_id := u16((rng >> 8) & u64(0xffff))
		unit_id := u8((rng >> 24) & u64(0xff))
		for i in 0 .. pdu_len {
			rng = oracle_xorshift64(rng)
			pdu[i] = u8(rng & u64(0xff))
		}
		n := encode_tcp_mbap_into(tx_id, unit_id, pdu[..pdu_len], mut buf) or {
			errors.destroy_error(err)
			assert false
			0
		}
		got_tx, got_unit, got_pdu := decode_tcp_mbap(buf[..n]) or {
			errors.destroy_error(err)
			assert false
			u16(0), u8(0), []u8{}
		}
		assert got_tx == tx_id
		assert got_unit == unit_id
		assert got_pdu == pdu[..pdu_len]

		buf[2] = 0x01
		if _, _, _ := decode_tcp_mbap(buf[..n]) {
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_frame
			errors.destroy_error(err)
		}
	}
}

fn test_law_word_order_and_scaling_oracle() {
	mut specs := [
		RegisterSpec{
			name:       'u32_be'
			address:    0
			kind:       .u32_t
			word_order: .big_word
			scale:      0.25
			offset:     -10.0
			unit:       'V'
		},
		RegisterSpec{
			name:       'u32_le'
			address:    2
			kind:       .u32_t
			word_order: .little_word
			scale:      0.25
			offset:     -10.0
			unit:       'V'
		},
		RegisterSpec{
			name:       'i32_le'
			address:    4
			kind:       .i32_t
			word_order: .little_word
			scale:      0.5
			offset:     2.0
			unit:       'A'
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

	mut rng := u64(0xdeadbeefcafebabe)
	mut regs_be := []u16{len: 2}
	mut regs_le := []u16{len: 2}
	defer {
		unsafe {
			regs_be.free()
			regs_le.free()
		}
	}
	for _ in 0 .. 40 {
		rng = oracle_xorshift64(rng)
		hi := u16((rng >> 16) & u64(0xffff))
		lo := u16(rng & u64(0xffff))
		regs_be[0] = hi
		regs_be[1] = lo
		regs_le[0] = lo
		regs_le[1] = hi
		expected_u32 := (u32(hi) << 16) | u32(lo)

		mut v_be := decode_register_value(&rmap, 'u32_be', regs_be, .valid) or {
			errors.destroy_error(err)
			assert false
			RegisterValue{}
		}
		mut v_le := decode_register_value(&rmap, 'u32_le', regs_le, .valid) or {
			v_be.destroy()
			errors.destroy_error(err)
			assert false
			RegisterValue{}
		}
		mut v_i32 := decode_register_value(&rmap, 'i32_le', regs_le, .valid) or {
			v_be.destroy()
			v_le.destroy()
			errors.destroy_error(err)
			assert false
			RegisterValue{}
		}
		assert v_be.raw_u32 == expected_u32
		assert v_le.raw_u32 == expected_u32
		assert math.abs(v_be.scaled - (f64(expected_u32) * 0.25 - 10.0)) < 1e-9
		assert math.abs(v_le.scaled - (f64(expected_u32) * 0.25 - 10.0)) < 1e-9
		assert math.abs(v_i32.scaled - (f64(i32(expected_u32)) * 0.5 + 2.0)) < 1e-9
		v_be.destroy()
		v_le.destroy()
		v_i32.destroy()
	}
}
