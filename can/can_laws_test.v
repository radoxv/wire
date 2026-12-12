module can

import base.errors

fn oracle_xorshift64(state u64) u64 {
	mut x := state
	x ^= x << 13
	x ^= x >> 7
	x ^= x << 17
	return x
}

fn oracle_fd_len_to_dlc(n int) int {
	if n >= 0 && n <= 8 {
		return n
	}
	return match n {
		12 { 9 }
		16 { 10 }
		20 { 11 }
		24 { 12 }
		32 { 13 }
		48 { 14 }
		64 { 15 }
		else { -1 }
	}
}

fn oracle_error_state(tx u16, rx u16) BusErrorState {
	if tx >= 256 {
		return .bus_off
	}
	if tx >= 128 || rx >= 128 {
		return .error_passive
	}
	return .error_active
}

fn check_fd_frame_dlc(data []u8) !u8 {
	mut f := new_frame(.fd_std_11, 0x100, false, false, false, data, 1)!
	defer {
		f.destroy()
	}
	return f.dlc_code()
}

fn test_law_iso11898_dlc_bijection() ! {
	for n in 0 .. 66 {
		exp := oracle_fd_len_to_dlc(n)
		if exp >= 0 {
			mut data := []u8{len: n, init: u8(n & 0xff)}
			dlc := check_fd_frame_dlc(data) or {
				unsafe { data.free() }
				return err
			}
			assert int(dlc) == exp
			rt_len := data_len_from_dlc(dlc, true) or {
				unsafe { data.free() }
				return err
			}
			assert rt_len == n
			unsafe { data.free() }
		} else {
			if _ := dlc_from_len(n, true) {
				assert false
			} else {
				assert errors.code_of(err) == err_invalid_dlc
				errors.destroy_error(err)
			}
		}
	}
}

fn test_law_iso11898_error_state_partition() {
	mut rng := u64(0x55555555aaaa1234)
	for _ in 0 .. 120 {
		rng = oracle_xorshift64(rng)
		tx := u16(rng % 320)
		rx := u16((rng >> 12) % 320)
		assert classify_bus_error_state(tx, rx) == oracle_error_state(tx, rx)
	}
}
