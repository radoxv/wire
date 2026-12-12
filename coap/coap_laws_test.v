module coap

import base.errors

struct CoapPrng {
mut:
	s u64
}

fn (mut p CoapPrng) next() u64 {
	p.s += u64(0x9e3779b97f4a7c15)
	mut z := p.s
	z = (z ^ (z >> 30)) * u64(0xbf58476d1ce4e5b9)
	z = (z ^ (z >> 27)) * u64(0x94d049bb133111eb)
	return z ^ (z >> 31)
}

fn oracle_is_newer_observe_seq(prev_seq u32, prev_mono_ns u64, next_seq u32, next_mono_ns u64) bool {
	if next_mono_ns < prev_mono_ns {
		return false
	}
	if next_mono_ns - prev_mono_ns > u64(128_000_000_000) {
		return true
	}
	a := prev_seq & u32(0xffffff)
	b := next_seq & u32(0xffffff)
	if a < b {
		return (b - a) < u32(8_388_608)
	}
	if a > b {
		return (a - b) > u32(8_388_608)
	}
	return false
}

fn build_random_packet(mut prng CoapPrng, types []MessageType) Packet {
	tkl := int(prng.next() % 9)
	mut tok := []u8{len: tkl}
	for i := 0; i < tkl; i++ {
		tok[i] = u8(prng.next() & 0xff)
	}
	opt_count := int(prng.next() % 6)
	mut opts := []CoapOption{len: opt_count}
	mut cur_num := u16(0)
	for i := 0; i < opt_count; i++ {
		delta := u16(prng.next() % 400)
		cur_num += delta
		vlen := int(prng.next() % 300)
		mut val := []u8{len: vlen}
		for j := 0; j < vlen; j++ {
			val[j] = u8(prng.next() & 0xff)
		}
		opts[i] = CoapOption{
			number: cur_num
			value:  val
			owned:  true
		}
	}
	plen := int(prng.next() % 128)
	mut pay := []u8{len: plen}
	for i := 0; i < plen; i++ {
		pay[i] = u8(prng.next() & 0xff)
	}
	mut code := u8(prng.next() & 0xff)
	if code == 0 {
		code = 1
	}
	return Packet{
		msg_type:   types[int(prng.next() % 4)]
		code:       code
		message_id: u16(prng.next() & 0xffff)
		token:      tok
		options:    opts
		payload:    pay
		owned:      true
	}
}

fn run_codec_law_iter(mut prng CoapPrng, limits CoapLimits, mut buf []u8, types []MessageType) ! {
	mut pkt := build_random_packet(mut prng, types)
	defer {
		pkt.destroy()
	}
	n := encode_packet_into(&pkt, mut buf, limits)!
	mut dec := decode_packet(buf[..n], limits)!
	defer {
		dec.destroy()
	}
	assert dec.msg_type == pkt.msg_type
	assert dec.code == pkt.code
	assert dec.message_id == pkt.message_id
	assert dec.token == pkt.token
	assert dec.options.len == pkt.options.len
	for i := 0; i < pkt.options.len; i++ {
		assert dec.options[i].number == pkt.options[i].number
		assert dec.options[i].value == pkt.options[i].value
	}
	assert dec.payload == pkt.payload

	// Error-atomicity: n - 1 buffer must fail without touching sentinel bytes
	mut short_buf := []u8{len: n - 1, init: u8(0xa5)}
	defer {
		unsafe { short_buf.free() }
	}
	if _ := encode_packet_into(&pkt, mut short_buf, limits) {
		assert false
	} else {
		assert errors.code_of(err) == err_buffer_too_small
		errors.destroy_error(err)
	}
	for b in short_buf {
		assert b == u8(0xa5)
	}
}

fn test_law_coap_codec_roundtrip_and_atomicity() ! {
	mut prng := CoapPrng{
		s: u64(0x9e3779b97f4a7c15)
	}
	limits := CoapLimits{
		max_payload_bytes: 512
		max_options:       8
		max_option_bytes:  512
		max_token_bytes:   8
	}
	types := [MessageType.confirmable, .non_confirmable, .acknowledgement, .reset]
	defer {
		unsafe { types.free() }
	}
	mut buf := []u8{len: 4096}
	defer {
		unsafe { buf.free() }
	}
	for iter := 0; iter < 40; iter++ {
		run_codec_law_iter(mut prng, limits, mut buf, types)!
	}
}

fn test_law_observe_24bit_ordering_oracle() {
	mut prng := CoapPrng{
		s: u64(0x123456789abcdef0)
	}
	for iter := 0; iter < 100; iter++ {
		prev_seq := u32(prng.next() & 0x00ffffff)
		next_seq := u32(prng.next() & 0x00ffffff)
		prev_ns := u64(1_000_000_000_000)
		mode := int(prng.next() % 4)
		next_ns := match mode {
			0 { prev_ns + observe_reorder_window_ns }
			1 { prev_ns + observe_reorder_window_ns + 1 }
			2 { prev_ns - u64(1) }
			else { prev_ns + (prng.next() % observe_reorder_window_ns) }
		}
		assert is_newer_observe_seq(prev_seq, prev_ns, next_seq, next_ns) == oracle_is_newer_observe_seq(prev_seq,
			prev_ns, next_seq, next_ns)
	}
}
