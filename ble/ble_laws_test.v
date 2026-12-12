module ble

import base.errors

struct BlePrng {
mut:
	s u64
}

fn (mut p BlePrng) next() u64 {
	p.s += u64(0x9e3779b97f4a7c15)
	mut z := p.s
	z = (z ^ (z >> 30)) * u64(0xbf58476d1ce4e5b9)
	z = (z ^ (z >> 27)) * u64(0x94d049bb133111eb)
	return z ^ (z >> 31)
}

fn run_adv_law_iter(mut prng BlePrng) ! {
	rec_count := 1 + int(prng.next() % 5)
	mut raw := []u8{cap: 160}
	defer {
		unsafe { raw.free() }
	}
	mut exp_types := []u8{cap: rec_count}
	defer {
		unsafe { exp_types.free() }
	}
	mut exp_lens := []int{cap: rec_count}
	defer {
		unsafe { exp_lens.free() }
	}
	for r := 0; r < rec_count; r++ {
		ad_type := u8(1 + (prng.next() % 255))
		dlen := int(prng.next() % 20)
		raw << u8(1 + dlen)
		raw << ad_type
		exp_types << ad_type
		exp_lens << dlen
		for j := 0; j < dlen; j++ {
			raw << u8(prng.next() & 0xff)
		}
	}
	mut fields := parse_advertisement_payload(raw, max_extended_adv_bytes)!
	defer {
		for i := 0; i < fields.len; i++ {
			fields[i].destroy()
		}
		unsafe { fields.free() }
	}
	assert fields.len == rec_count
	for i := 0; i < rec_count; i++ {
		assert !fields[i].trusted
		assert fields[i].ad_type == exp_types[i]
		assert fields[i].data.len == exp_lens[i]
	}

	// Truncating last byte always fails closed
	if _ := parse_advertisement_payload(raw[..raw.len - 1], max_extended_adv_bytes) {
		assert false
	} else {
		assert errors.code_of(err) == err_malformed_advertisement
		errors.destroy_error(err)
	}
}

fn test_law_advertisement_ltv_roundtrip_and_untrusted() ! {
	mut prng := BlePrng{
		s: u64(0x517cc1b727220a95)
	}
	for iter := 0; iter < 40; iter++ {
		run_adv_law_iter(mut prng)!
	}
}

fn test_law_uuid_roundtrip_and_address_privacy() ! {
	mut prng := BlePrng{
		s: u64(0x0f0e0d0c0b0a0908)
	}
	mut buf := []u8{len: 36}
	defer {
		unsafe { buf.free() }
	}
	for iter := 0; iter < 30; iter++ {
		short_id := u16(1 + (prng.next() % 0xfffe))
		u := uuid_from_u16(short_id)!
		n := u.format_hex_into(mut buf)!
		assert n == 36
		s := unsafe { tos(buf.data, n) }
		u2 := parse_uuid(s)!
		assert u.equal(u2)
	}

	kinds := [AddressKind.unset, .random_resolvable_private, .random_non_resolvable_private]
	defer {
		unsafe { kinds.free() }
	}
	for k in kinds {
		p := Peripheral{
			opaque_handle:    1
			address_kind:     k
			observed_mono_ns: 100
		}
		assert !p.is_address_stable()
	}
}
