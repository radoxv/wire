module wire

import base.errors

fn oracle_xorshift64(state u64) u64 {
	mut x := state
	x ^= x << 13
	x ^= x >> 7
	x ^= x << 17
	return x
}

fn test_law_wire_frame_roundtrip_and_bitflip() {
	limits := FrameLimits{
		max_frame_bytes:  256
		max_header_bytes: 32
	}
	mut rng := u64(0x9e3779b97f4a7c15)
	mut buf := []u8{len: 512}
	defer {
		unsafe { buf.free() }
	}
	mut payload := []u8{len: 128}
	defer {
		unsafe { payload.free() }
	}

	for iter in 0 .. 40 {
		rng = oracle_xorshift64(rng)
		plen := int(rng % 128)
		kind := u16((rng >> 8) & 0xffff)
		flags := u16((rng >> 24) & 0xffff)
		seq := rng
		for i := 0; i < plen; i++ {
			rng = oracle_xorshift64(rng)
			payload[i] = u8(rng & 0xff)
		}
		mut f := new_frame(kind, flags, seq, payload[..plen]) or {
			errors.destroy_error(err)
			assert false
			Frame{}
		}
		n := encode_wire_frame_into(f, mut buf, .crc32c, limits) or {
			f.destroy()
			errors.destroy_error(err)
			assert false
			0
		}
		mut dec, consumed := decode_wire_frame(buf[..n], .crc32c, limits) or {
			f.destroy()
			errors.destroy_error(err)
			assert false
			Frame{}, 0
		}
		assert consumed == n
		assert dec.kind == kind
		assert dec.flags == flags
		assert dec.sequence == seq
		assert dec.payload == payload[..plen]
		dec.destroy()
		f.destroy()

		// Flip a deterministic bit in frame and verify rejection (corrupt or limit_exceeded if length field flipped)
		idx := int((rng >> 16) % u64(n))
		buf[idx] ^= u8(1) << u8(iter % 8)
		if mut bad, _ := decode_wire_frame(buf[..n], .crc32c, limits) {
			bad.destroy()
			assert false
		} else {
			code := errors.code_of(err)
			assert code == err_corrupt_frame || code == err_limit_exceeded
			errors.destroy_error(err)
		}
	}
}

fn make_law_uri(scheme string, i int, port u16) string {
	return '${scheme}://node-${i}.acme.test:${port}/v1/data'
}

fn test_law_endpoint_format_parse_roundtrip_and_atomicity() {
	schemes := ['https', 'http', 'mqtts', 'mqtt', 'coap', 'coaps']
	defer {
		unsafe { (&array(&schemes)).free() }
	}
	mut rng := u64(0x123456789abcdef1)
	mut dst := []u8{len: 256}
	defer {
		unsafe { dst.free() }
	}
	mut tiny := []u8{len: 8, init: u8(0x7e)}
	defer {
		unsafe { tiny.free() }
	}
	for i in 0 .. 24 {
		rng = oracle_xorshift64(rng)
		scheme := schemes[int(rng % u64(schemes.len))]
		port := u16(1024 + (rng % 30000))
		uri := make_law_uri(scheme, i, port)
		mut ep := parse_endpoint(uri, schemes, 256) or {
			unsafe { uri.free() }
			errors.destroy_error(err)
			assert false
			Endpoint{}
		}
		n := ep.format_into(mut dst) or {
			ep.destroy()
			unsafe { uri.free() }
			errors.destroy_error(err)
			assert false
			0
		}
		formatted := dst[..n].bytestr()
		assert formatted == uri
		mut ep2 := parse_endpoint(formatted, schemes, 256) or {
			unsafe { formatted.free() }
			ep.destroy()
			unsafe { uri.free() }
			errors.destroy_error(err)
			assert false
			Endpoint{}
		}
		assert ep2.scheme == ep.scheme
		assert ep2.host == ep.host
		assert ep2.port == ep.port
		assert ep2.path == ep.path
		ep2.destroy()

		if _ := ep.format_into(mut tiny) {
			assert false
		} else {
			assert errors.code_of(err) == err_buffer_too_small
			errors.destroy_error(err)
		}
		for b in tiny {
			assert b == u8(0x7e)
		}

		ep.destroy()
		unsafe {
			formatted.free()
			uri.free()
		}
	}
}
