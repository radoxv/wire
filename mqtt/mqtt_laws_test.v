module mqtt

import base.errors

// Independent reference VBI decoder for law testing.
fn ref_vbi_len(v u32) int {
	if v < 128 {
		return 1
	}
	if v < 16_384 {
		return 2
	}
	if v < 2_097_152 {
		return 3
	}
	return 4
}

// Independent reference MQTT 5.0 topic matcher using explicit level index scanning.
fn ref_topic_matches(filter string, topic string) bool {
	if topic != '' && (filter[0] == `#` || filter[0] == `+`) && topic[0] == `$` {
		return false
	}
	mut f_starts := []int{cap: 16}
	mut f_ends := []int{cap: 16}
	mut t_starts := []int{cap: 16}
	mut t_ends := []int{cap: 16}
	defer {
		unsafe {
			f_starts.free()
			f_ends.free()
			t_starts.free()
			t_ends.free()
		}
	}
	mut s := 0
	for i := 0; i <= filter.len; i++ {
		if i == filter.len || filter[i] == `/` {
			f_starts << s
			f_ends << i
			s = i + 1
		}
	}
	s = 0
	for i := 0; i <= topic.len; i++ {
		if i == topic.len || topic[i] == `/` {
			t_starts << s
			t_ends << i
			s = i + 1
		}
	}
	for idx := 0; idx < f_starts.len; idx++ {
		fl := f_ends[idx] - f_starts[idx]
		if fl == 1 && filter[f_starts[idx]] == `#` {
			return true
		}
		if idx >= t_starts.len {
			return false
		}
		tl := t_ends[idx] - t_starts[idx]
		if fl == 1 && filter[f_starts[idx]] == `+` {
			continue
		}
		if fl != tl {
			return false
		}
		for k := 0; k < fl; k++ {
			if filter[f_starts[idx] + k] != topic[t_starts[idx] + k] {
				return false
			}
		}
	}
	return f_starts.len == t_starts.len
}

fn test_law_vbi_bijection_and_canonical_rejection() ! {
	mut state := u64(0x9e3779b97f4a7c15)
	mut buf := []u8{len: 4}
	defer {
		unsafe { buf.free() }
	}
	for _ in 0 .. 250 {
		state = state * u64(6364136223846793005) + u64(1442695040888963407)
		val := u32(state % u64(max_vbi_value + 1))
		n := encode_vbi_into(val, mut buf)!
		assert n == ref_vbi_len(val)
		dec, consumed := decode_vbi(buf[..n])!
		assert dec == val
		assert consumed == n
		if n < 4 {
			// Force non-canonical trailing 0x00 continuation
			mut bad := []u8{len: n + 1}
			for i := 0; i < n; i++ {
				bad[i] = buf[i]
			}
			bad[n - 1] |= 0x80
			bad[n] = 0x00
			if _, _ := decode_vbi(bad) {
				unsafe { bad.free() }
				assert false
			} else {
				assert errors.code_of(err) == err_invalid_vbi
				errors.destroy_error(err)
			}
			unsafe { bad.free() }
		}
	}
}

fn test_law_topic_matching_oracle_and_dollar_isolation() ! {
	filters := ['#', '+', '+/+', 'a/+', 'a/#', 'a/+/c', '/+', '/#', r'$SYS/#', r'$SYS/+/clients']
	topics := ['a', 'a/', 'a/b', 'a/b/c', '/a', '/a/b', r'$SYS/broker/clients', r'$SYS/v1']
	defer {
		unsafe {
			(&array(&filters)).free()
			(&array(&topics)).free()
		}
	}
	for f in filters {
		for t in topics {
			got := topic_matches(f, t)!
			exp := ref_topic_matches(f, t)
			assert got == exp
		}
	}
}
