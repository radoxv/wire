module coap

import base.clock
import base.context as bctx
import base.errors
import observe
import time
import wire

struct MockCoapTransport {
mut:
	calls        int
	last_action  ObserveAction
	last_path    string
	resp_token   []u8
	resp_payload []u8
	resp_code    u8
	resp_obs_seq u32
	resp_has_obs bool
	override_tok bool
	fail_with    int
}

fn mock_coap_exchange(self voidptr, mut ctx bctx.Context, ep &wire.Endpoint, tls &wire.TlsPolicy, req &Request, limits CoapLimits) !Response {
	_ = ctx
	_ = ep
	_ = tls
	_ = limits
	mut m := unsafe { &MockCoapTransport(self) }
	m.calls++
	m.last_action = req.observe_action
	m.last_path = req.uri_path
	if m.fail_with != 0 {
		return errors.new_literal(m.fail_with, .unavailable, 'mock transport failure')
	}
	tok := if m.override_tok { m.resp_token } else { req.token }
	return new_response(.acknowledgement, m.resp_code, req.message_id, tok, m.resp_payload,
		m.resp_obs_seq, m.resp_has_obs)
}

fn default_limits() CoapLimits {
	return CoapLimits{
		max_payload_bytes: 1024
		max_options:       16
		max_option_bytes:  1024
		max_token_bytes:   8
	}
}

fn test_limits_validation() {
	if _ := CoapLimits{}.validate() {
		assert false
	} else {
		errors.destroy_error(err)
	}
	if _ := (CoapLimits{
		max_payload_bytes: 1
		max_options:       1
		max_option_bytes:  1
		max_token_bytes:   9
	}).validate()
	{
		assert false
	} else {
		errors.destroy_error(err)
	}
	default_limits().validate() or { assert false }
}

fn test_packet_roundtrip_and_extended_options() ! {
	limits := default_limits()
	tok := [u8(0xde), 0xad, 0xbe, 0xef]
	defer {
		unsafe { tok.free() }
	}
	v1 := [u8(`t`), u8(`e`), u8(`m`), u8(`p`)]
	defer {
		unsafe { v1.free() }
	}
	mut v2 := []u8{len: 20, init: u8(0x41)}
	defer {
		unsafe { v2.free() }
	}
	mut v3 := []u8{len: 275, init: u8(0x42)}
	defer {
		unsafe { v3.free() }
	}
	opts := [
		CoapOption{
			number: 11
			value:  v1
		},
		CoapOption{
			number: 25
			value:  v2
		},
		CoapOption{
			number: 300
			value:  v3
		},
	]
	defer {
		unsafe { opts.free() }
	}
	payload := [u8(0x01), 0x02, 0x03, 0x04]
	defer {
		unsafe { payload.free() }
	}
	pkt := Packet{
		msg_type:   .confirmable
		code:       MethodCode.get.wire_code()
		message_id: 0x1234
		token:      tok
		options:    opts
		payload:    payload
	}
	mut buf := []u8{len: 512}
	defer {
		unsafe { buf.free() }
	}
	n := encode_packet_into(&pkt, mut buf, limits)!
	mut dec := decode_packet(buf[..n], limits)!
	defer {
		dec.destroy()
	}
	assert dec.msg_type == .confirmable
	assert dec.code == MethodCode.get.wire_code()
	assert dec.message_id == 0x1234
	assert dec.token == tok
	assert dec.options.len == 3
	assert dec.options[0].number == 11
	assert dec.options[0].value == v1
	assert dec.options[1].number == 25
	assert dec.options[1].value == v2
	assert dec.options[2].number == 300
	assert dec.options[2].value == v3
	assert dec.payload == payload
}

fn test_encode_atomic_and_rejections() {
	limits := default_limits()
	tok := [u8(0xaa), 0xbb]
	defer {
		unsafe { tok.free() }
	}
	payload := [u8(1), 2, 3]
	defer {
		unsafe { payload.free() }
	}
	pkt := Packet{
		msg_type:   .non_confirmable
		code:       code_content
		message_id: 7
		token:      tok
		payload:    payload
	}
	mut small := []u8{len: 4, init: u8(0x5a)}
	defer {
		unsafe { small.free() }
	}
	if _ := encode_packet_into(&pkt, mut small, limits) {
		assert false
	} else {
		assert errors.code_of(err) == err_buffer_too_small
		errors.destroy_error(err)
	}
	for b in small {
		assert b == u8(0x5a)
	}

	// Unsorted options rejected
	o1 := CoapOption{
		number: 11
	}
	o2 := CoapOption{
		number: 3
	}
	bad_opts := [o1, o2]
	defer {
		unsafe { bad_opts.free() }
	}
	bad_pkt := Packet{
		msg_type:   .confirmable
		code:       MethodCode.get.wire_code()
		message_id: 1
		options:    bad_opts
	}
	mut out := []u8{len: 64}
	defer {
		unsafe { out.free() }
	}
	if _ := encode_packet_into(&bad_pkt, mut out, limits) {
		assert false
	} else {
		assert errors.code_of(err) == err_malformed_packet
		errors.destroy_error(err)
	}

	// RFC 7252 §4.1 Empty message (code == 0) with token or payload rejected on encode
	empty_with_tok := Packet{
		msg_type:   .acknowledgement
		code:       0
		message_id: 1
		token:      tok
	}
	if _ := encode_packet_into(&empty_with_tok, mut out, limits) {
		assert false
	} else {
		assert errors.code_of(err) == err_malformed_packet
		errors.destroy_error(err)
	}
	empty_with_pay := Packet{
		msg_type:   .acknowledgement
		code:       0
		message_id: 1
		payload:    payload
	}
	if _ := encode_packet_into(&empty_with_pay, mut out, limits) {
		assert false
	} else {
		assert errors.code_of(err) == err_malformed_packet
		errors.destroy_error(err)
	}
}

fn test_decode_malformed_and_limits() {
	limits := CoapLimits{
		max_payload_bytes: 4
		max_options:       1
		max_option_bytes:  4
		max_token_bytes:   2
	}
	// Truncated header
	short := [u8(0x40), 0x01, 0x00]
	defer {
		unsafe { short.free() }
	}
	if _ := decode_packet(short, limits) {
		assert false
	} else {
		assert errors.code_of(err) == err_malformed_packet
		errors.destroy_error(err)
	}
	// Version != 1
	bad_ver := [u8(0x80), 0x01, 0x00, 0x01]
	defer {
		unsafe { bad_ver.free() }
	}
	if _ := decode_packet(bad_ver, limits) {
		assert false
	} else {
		assert errors.code_of(err) == err_malformed_packet
		errors.destroy_error(err)
	}
	// TKL > 8
	bad_tkl := [u8(0x49), 0x01, 0x00, 0x01]
	defer {
		unsafe { bad_tkl.free() }
	}
	if _ := decode_packet(bad_tkl, limits) {
		assert false
	} else {
		assert errors.code_of(err) == err_malformed_packet
		errors.destroy_error(err)
	}
	// TKL > limits.max_token_bytes (3 > 2)
	big_tkl := [u8(0x43), 0x01, 0x00, 0x01, 1, 2, 3]
	defer {
		unsafe { big_tkl.free() }
	}
	if _ := decode_packet(big_tkl, limits) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_token
		errors.destroy_error(err)
	}
	// Bare 0xFF payload marker
	bare_ff := [u8(0x40), 0x01, 0x00, 0x01, 0xff]
	defer {
		unsafe { bare_ff.free() }
	}
	if _ := decode_packet(bare_ff, limits) {
		assert false
	} else {
		assert errors.code_of(err) == err_malformed_packet
		errors.destroy_error(err)
	}
	// Reserved nibble 15 in option length
	res_15 := [u8(0x40), 0x01, 0x00, 0x01, 0x1f]
	defer {
		unsafe { res_15.free() }
	}
	if _ := decode_packet(res_15, limits) {
		assert false
	} else {
		assert errors.code_of(err) == err_malformed_packet
		errors.destroy_error(err)
	}
	// Payload exceeds max_payload_bytes
	over_pay := [u8(0x40), 0x01, 0x00, 0x01, 0xff, 1, 2, 3, 4, 5]
	defer {
		unsafe { over_pay.free() }
	}
	if _ := decode_packet(over_pay, limits) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	// RFC 7252 §4.1 Empty message (code == 0) with token or payload rejected on decode
	empty_bad_tok := [u8(0x61), 0x00, 0x00, 0x01, 0xaa]
	defer {
		unsafe { empty_bad_tok.free() }
	}
	if _ := decode_packet(empty_bad_tok, limits) {
		assert false
	} else {
		assert errors.code_of(err) == err_malformed_packet
		errors.destroy_error(err)
	}
	empty_bad_pay := [u8(0x60), 0x00, 0x00, 0x01, 0xff, 0x01]
	defer {
		unsafe { empty_bad_pay.free() }
	}
	if _ := decode_packet(empty_bad_pay, limits) {
		assert false
	} else {
		assert errors.code_of(err) == err_malformed_packet
		errors.destroy_error(err)
	}
}

fn test_observe_ordering_and_freshness() ! {
	assert is_newer_observe_seq(10, 1000, 11, 2000)
	assert !is_newer_observe_seq(11, 1000, 10, 2000)
	assert is_newer_observe_seq(0x00ffffff, 1000, 0x00000001, 2000)
	assert !is_newer_observe_seq(100, 1000, 50, 1000 + observe_reorder_window_ns)
	assert is_newer_observe_seq(100, 1000, 50, 1000 + observe_reorder_window_ns + 1)
	assert !is_newer_observe_seq(10, 2000, 11, 1000)

	assert is_representation_fresh(1000, 1500, 500)
	assert !is_representation_fresh(1000, 1501, 500)
	assert !is_representation_fresh(1000, 1000, 0)

	tok := [u8(0x11), 0x22]
	defer {
		unsafe { tok.free() }
	}
	bad_tok := [u8(0x99)]
	defer {
		unsafe { bad_tok.free() }
	}
	pay := [u8(0x41)]
	defer {
		unsafe { pay.free() }
	}

	mut h := ObserveHandle{
		uri_path:    '/temp'.clone()
		token:       clone_bytes(tok)
		max_age_ns:  5_000_000_000
		initialized: true
	}
	defer {
		h.destroy()
	}
	mut r1 := new_response(.acknowledgement, code_content, 1, tok, pay, 10, true)!
	defer {
		r1.destroy()
	}
	h.accept_notification(&r1, 1_000_000_000)!
	assert h.is_fresh(6_000_000_000)
	assert !h.is_fresh(6_000_000_001)

	mut r_stale := new_response(.non_confirmable, code_content, 2, tok, pay, 9, true)!
	defer {
		r_stale.destroy()
	}
	if _ := h.accept_notification(&r_stale, 2_000_000_000) {
		assert false
	} else {
		assert errors.code_of(err) == err_stale_observe
		errors.destroy_error(err)
	}
	assert h.state.last_seq == 10

	mut r_mismatch := new_response(.non_confirmable, code_content, 3, bad_tok, pay, 11, true)!
	defer {
		r_mismatch.destroy()
	}
	if _ := h.accept_notification(&r_mismatch, 2_000_000_000) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_token
		errors.destroy_error(err)
	}
}

fn run_client_dtls_tests(clk_ref observe.ClockRef, ep_plain wire.Endpoint, ep_sec wire.Endpoint, mut mock MockCoapTransport, mut ctx bctx.Context) ! {
	plain_tls := wire.TlsPolicy{
		mode: .disabled_plaintext_only
	}
	strict_tls := wire.TlsPolicy{
		mode:            .verify_strict
		min_version:     .tls_1_3
		verify_hostname: true
		trust_store_id:  'iot-ca'
	}
	no_dtls := CoapTransportRef{
		self:          &mock
		exchange_fn:   mock_coap_exchange
		supports_dtls: false
		name:          'udp-only'
	}
	with_dtls := CoapTransportRef{
		self:          &mock
		exchange_fn:   mock_coap_exchange
		supports_dtls: true
		name:          'dtls-stack'
	}

	// coap:// with require_dtls + plaintext fails closed
	if _ := new_client(ClientConfig{
		endpoint:           ep_plain
		tls:                plain_tls
		security_policy:    .require_dtls
		limits:             default_limits()
		observe_max_age_ns: 10_000_000_000
		clock:              clk_ref
	}, with_dtls)
	{
		assert false
	} else {
		assert errors.code_of(err) == err_security_required
		errors.destroy_error(err)
	}

	// coap:// with require_dtls + strict_tls fails closed
	if _ := new_client(ClientConfig{
		endpoint:           ep_plain
		tls:                strict_tls
		security_policy:    .require_dtls
		limits:             default_limits()
		observe_max_age_ns: 10_000_000_000
		clock:              clk_ref
	}, with_dtls)
	{
		assert false
	} else {
		assert errors.code_of(err) == err_security_required
		errors.destroy_error(err)
	}

	// strict DTLS with !supports_dtls fails closed
	if _ := new_client(ClientConfig{
		endpoint:           ep_sec
		tls:                strict_tls
		security_policy:    .require_dtls
		limits:             default_limits()
		observe_max_age_ns: 10_000_000_000
		clock:              clk_ref
	}, no_dtls)
	{
		assert false
	} else {
		assert errors.code_of(err) == err_security_required
		errors.destroy_error(err)
	}

	mut client := new_client(ClientConfig{
		endpoint:           ep_sec
		tls:                strict_tls
		security_policy:    .require_dtls
		limits:             default_limits()
		observe_max_age_ns: 10_000_000_000
		clock:              clk_ref
	}, with_dtls)!
	defer {
		client.destroy()
	}

	tok := [u8(0x01), 0x02]
	defer {
		unsafe { tok.free() }
	}
	mut resp := client.get(mut ctx, '/temp', tok)!
	assert resp.is_success()
	assert resp.payload == mock.resp_payload
	resp.destroy()

	mut obs_h := client.observe(mut ctx, '/temp', tok)!
	defer {
		obs_h.destroy()
	}
	assert mock.last_action == .register
	assert obs_h.is_fresh(1_000_000)
	client.cancel_observe(mut ctx, mut obs_h)!
	assert mock.last_action == .deregister

	// Token mismatch rejected
	mock.override_tok = true
	bad_tok := [u8(0xff)]
	defer {
		unsafe { bad_tok.free() }
	}
	mock.resp_token = bad_tok
	if _ := client.get(mut ctx, '/temp', tok) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_token
		errors.destroy_error(err)
	}
	mock.override_tok = false

	// Canceled context rejected before transport
	mut cctx, mut cancel := bctx.with_cancel(mut ctx, bctx.ContextOptions{
		max_callbacks: 4
		max_children:  4
	})!
	defer {
		cctx.destroy()
		cancel.close()
	}
	cancel.cancel()
	prev_calls := mock.calls
	if _ := client.get(mut cctx, '/temp', tok) {
		assert false
	} else {
		assert errors.code_of(err) == err_canceled
		errors.destroy_error(err)
	}
	assert mock.calls == prev_calls

	client.destroy()
	client.destroy()
	if _ := client.get(mut ctx, '/temp', tok) {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
}

fn test_client_dtls_gating_and_operations() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 1_000_000)!
	clk_ref := observe.manual_clock_ref(mc) or {
		mc.destroy()
		return err
	}

	schemes := ['coap', 'coaps']
	mut ep_plain := wire.parse_endpoint('coap://sensor.local:5683/temp', schemes, 256) or {
		unsafe { (&array(&schemes)).free() }
		mc.destroy()
		return err
	}
	mut ep_sec := wire.parse_endpoint('coaps://sensor.local:5684/temp', schemes, 256) or {
		ep_plain.destroy()
		unsafe { (&array(&schemes)).free() }
		mc.destroy()
		return err
	}

	mut mock := MockCoapTransport{
		resp_code:    code_content
		resp_payload: [u8(0x31), 0x32]
		resp_obs_seq: 1
		resp_has_obs: true
	}
	mut ctx := bctx.background()
	run_client_dtls_tests(clk_ref, ep_plain, ep_sec, mut mock, mut ctx) or {
		ctx.destroy()
		unsafe { mock.resp_payload.free() }
		ep_sec.destroy()
		ep_plain.destroy()
		unsafe { (&array(&schemes)).free() }
		mc.destroy()
		return err
	}
	ctx.destroy()
	unsafe { mock.resp_payload.free() }
	ep_sec.destroy()
	ep_plain.destroy()
	unsafe { (&array(&schemes)).free() }
	mc.destroy()
}

fn mock_coap_unset_response(self voidptr, mut ctx bctx.Context, ep &wire.Endpoint, tls &wire.TlsPolicy, req &Request, limits CoapLimits) !Response {
	_ = self
	_ = ctx
	_ = ep
	_ = tls
	_ = limits
	mut owned_tok := clone_bytes(req.token)
	mut owned_pay := []u8{len: 4, init: u8(0x55)}
	return Response{
		msg_type: .unset
		code:     code_content
		token:    owned_tok
		payload:  owned_pay
		owned:    true
	}
}

fn test_coap_exchange_preserves_terminal_dtls_errors() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 1000)!
	defer {
		mc.destroy()
	}
	schemes := ['coaps']
	defer {
		unsafe { (&array(&schemes)).free() }
	}
	mut ep := wire.parse_endpoint('coaps://sensor.local:5684/t', schemes, 256)!
	defer {
		ep.destroy()
	}
	mut mock := MockCoapTransport{}
	mut client := new_client(ClientConfig{
		endpoint:           ep
		tls:                wire.TlsPolicy{
			mode:            .verify_strict
			min_version:     .tls_1_3
			verify_hostname: true
			trust_store_id:  'iot-ca'
		}
		security_policy:    .require_dtls
		limits:             default_limits()
		observe_max_age_ns: 10_000_000_000
		clock:              observe.manual_clock_ref(mc)!
	}, CoapTransportRef{
		self:          &mock
		exchange_fn:   mock_coap_exchange
		supports_dtls: true
		name:          'dtls-stack'
	})!
	defer {
		client.destroy()
	}
	mut ctx := bctx.background()
	codes := [wire.err_peer_verification_failed, wire.err_trust_store_unavailable,
		wire.err_tls_requirement_unsupported, wire.err_egress_denied]!
	for i, code in codes {
		mock.fail_with = code
		if mut response := client.get(mut ctx, '/t', []u8{}) {
			response.destroy()
			assert false
		} else {
			if code == wire.err_egress_denied {
				assert errors.code_of(err) == err_provider_failed
				assert err.msg() == 'coap transport failed'
			} else {
				assert errors.code_of(err) == code
				assert err.msg() == 'mock transport failure'
			}
			errors.destroy_error(err)
		}
		assert mock.calls == i + 1
	}
}

fn test_coap_client_rejects_unset_response_msg_type() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 1_000_000)!
	defer {
		mc.destroy()
	}
	clk_ref := observe.manual_clock_ref(mc)!
	schemes := ['coaps']
	defer {
		unsafe { (&array(&schemes)).free() }
	}
	mut ep_sec := wire.parse_endpoint('coaps://sensor.local:5684/temp', schemes, 256)!
	defer {
		ep_sec.destroy()
	}
	mut client := new_client(ClientConfig{
		endpoint:           ep_sec
		tls:                wire.TlsPolicy{
			mode:            .verify_strict
			min_version:     .tls_1_3
			verify_hostname: true
			trust_store_id:  'iot-ca'
		}
		security_policy:    .require_dtls
		limits:             default_limits()
		observe_max_age_ns: 10_000_000_000
		clock:              clk_ref
	}, CoapTransportRef{
		self:          unsafe { nil }
		exchange_fn:   mock_coap_unset_response
		supports_dtls: true
		name:          'unset-resp-coap'
	})!
	defer {
		client.destroy()
	}
	mut ctx := bctx.background()
	// Local rejection on oversized token must not advance next_msg_id.
	msg_id_before := client.next_msg_id
	mut too_long_tok := []u8{len: 9, init: u8(0xaa)}
	defer {
		unsafe { too_long_tok.free() }
	}
	if mut r_tok := client.get(mut ctx, '/temp', too_long_tok) {
		r_tok.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_token
		errors.destroy_error(err)
	}
	assert client.next_msg_id == msg_id_before
	if mut h_tok := client.observe(mut ctx, '/temp', too_long_tok) {
		h_tok.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_token
		errors.destroy_error(err)
	}
	assert client.next_msg_id == msg_id_before

	// Transport returning msg_type == .unset with allocated token/payload fails closed with 0 leaks.
	tok := [u8(0x01), 0x02]
	defer {
		unsafe { tok.free() }
	}
	if mut resp := client.get(mut ctx, '/temp', tok) {
		resp.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_malformed_packet
		errors.destroy_error(err)
	}
	if mut resp_empty := client.get(mut ctx, '/temp', []u8{}) {
		resp_empty.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_malformed_packet
		errors.destroy_error(err)
	}
}
