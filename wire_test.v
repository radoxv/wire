module wire

import base.clock
import base.context as bctx
import base.errors
import codec
import observe
import security.capabilities
import sync
import tasks.resilience
import time

struct MockTransport {
mut:
	connect_calls int
	send_calls    int
	recv_calls    int
	close_calls   int
	fail_connect  bool
	connect_error int
	fail_send     bool
	fail_recv     bool
	fail_close    bool
	oversize_recv bool
}

fn mock_connect(self voidptr, mut ctx bctx.Context, ep &Endpoint, tls &TlsPolicy) ! {
	_ = ctx
	_ = ep
	_ = tls
	mut st := unsafe { &MockTransport(self) }
	st.connect_calls++
	if st.connect_error != 0 {
		return errors.new_literal(st.connect_error, .conflict, 'mock terminal TLS failure')
	}
	if st.fail_connect {
		return errors.new_literal(err_provider_failed, .unavailable, 'mock connect failed')
	}
}

fn mock_send(self voidptr, mut ctx bctx.Context, frame &Frame) !int {
	_ = ctx
	mut st := unsafe { &MockTransport(self) }
	st.send_calls++
	if st.fail_send {
		return errors.new_literal(err_provider_failed, .unavailable, 'mock send failed')
	}
	return frame.payload.len + 12
}

fn mock_recv(self voidptr, mut ctx bctx.Context, limits FrameLimits) !Frame {
	_ = ctx
	_ = limits
	mut st := unsafe { &MockTransport(self) }
	st.recv_calls++
	if st.fail_recv {
		return errors.new_literal(err_provider_failed, .unavailable, 'mock recv failed')
	}
	if st.oversize_recv {
		mut big := []u8{len: 64, init: u8(0xab)}
		defer {
			unsafe { big.free() }
		}
		return new_frame(1, 0, 9, big)
	}
	mut payload := [u8(1), 2, 3, 4]
	defer {
		unsafe { payload.free() }
	}
	return new_frame(7, 2, 11, payload)
}

fn mock_close(self voidptr) ! {
	mut st := unsafe { &MockTransport(self) }
	st.close_calls++
	if st.fail_close {
		return errors.new_literal(err_provider_failed, .unavailable, 'mock close failed')
	}
}

fn make_test_clock() !(clock.ManualClock, observe.ClockRef) {
	mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 1000)!
	clk := observe.manual_clock_ref(mc)!
	return mc, clk
}

fn make_strict_tls() TlsPolicy {
	return TlsPolicy{
		mode:            .verify_strict
		min_version:     .tls_1_3
		verify_hostname: true
		trust_store_id:  'system-roots'
	}
}

fn test_wire_honest_tls_and_zero_values() {
	assert !has_builtin_tls_stack()
	assert version == '0.3.2'

	if _ := (TlsPolicy{}).validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if _ := (TlsPolicy{
		mode:            .disabled_plaintext_only
		verify_hostname: true
	}).validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if _ := (FrameLimits{}).validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if _ := (ReconnectPolicy{}).validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	if _ := (TransportProviderRef{}).validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	ep_zero := Endpoint{}
	assert !ep_zero.is_valid()
	if _ := ep_zero.validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
}

fn test_wire_endpoint_parse_format_and_rejections() {
	schemes := ['mqtts', 'https', 'http', 'opc.tcp']
	defer {
		unsafe { (&array(&schemes)).free() }
	}
	mut ep := parse_endpoint('MQTTS://broker.acme.test:8883/telemetry', schemes, 128) or {
		errors.destroy_error(err)
		assert false
		Endpoint{}
	}
	defer {
		ep.destroy()
	}
	assert ep.is_valid()
	assert ep.scheme == 'mqtts'
	assert ep.host == 'broker.acme.test'
	assert ep.port == 8883
	assert ep.path == '/telemetry'
	assert ep.transport == .tls
	assert ep.is_secure_scheme()

	mut small := []u8{len: 8, init: u8(0x5a)}
	defer {
		unsafe { small.free() }
	}
	if _ := ep.format_into(mut small) {
		assert false
	} else {
		assert errors.code_of(err) == err_buffer_too_small
		errors.destroy_error(err)
	}
	for b in small {
		assert b == u8(0x5a)
	}

	mut out := []u8{len: 128}
	defer {
		unsafe { out.free() }
	}
	n := ep.format_into(mut out) or {
		errors.destroy_error(err)
		assert false
		0
	}
	formatted := out[..n].bytestr()
	assert formatted == 'mqtts://broker.acme.test:8883/telemetry'
	unsafe { formatted.free() }

	// IPv6 host + default port
	mut ep6 := parse_endpoint('https://[::1]/v1', schemes, 128) or {
		errors.destroy_error(err)
		assert false
		Endpoint{}
	}
	defer {
		ep6.destroy()
	}
	assert ep6.host == '[::1]'
	assert ep6.port == 443
	assert ep6.path == '/v1'

	// Userinfo rejected
	if mut bad := parse_endpoint('https://user:pass@api.acme.test:443/v1', schemes, 128) {
		bad.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_uri
		errors.destroy_error(err)
	}
	// Disallowed scheme rejected
	if mut bad2 := parse_endpoint('ftp://files.acme.test:21/data', schemes, 128) {
		bad2.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_unsupported_scheme
		errors.destroy_error(err)
	}
	// Path traversal rejected
	if mut bad3 := parse_endpoint('http://api.acme.test:80/a/../b', schemes, 128) {
		bad3.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_uri
		errors.destroy_error(err)
	}
	// Port 0 rejected
	if mut bad4 := parse_endpoint('http://api.acme.test:0/a', schemes, 128) {
		bad4.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_uri
		errors.destroy_error(err)
	}
	// Exceeds max_uri_bytes
	if mut bad5 := parse_endpoint('http://api.acme.test:80/a', schemes, 10) {
		bad5.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
}

fn test_wire_frame_encode_decode_and_tamper() {
	limits := FrameLimits{
		max_frame_bytes:  64
		max_header_bytes: 16
	}
	mut payload := [u8(0xde), 0xad, 0xbe, 0xef]
	defer {
		unsafe { payload.free() }
	}
	mut f := new_frame(3, 1, 42, payload) or {
		errors.destroy_error(err)
		assert false
		Frame{}
	}
	defer {
		f.destroy()
	}

	mut small := []u8{len: 4, init: u8(0x5a)}
	defer {
		unsafe { small.free() }
	}
	if _ := encode_wire_frame_into(f, mut small, .crc32c, limits) {
		assert false
	} else {
		assert errors.code_of(err) == err_buffer_too_small
		errors.destroy_error(err)
	}
	for b in small {
		assert b == u8(0x5a)
	}

	mut buf := []u8{len: 128}
	defer {
		unsafe { buf.free() }
	}
	n := encode_wire_frame_into(f, mut buf, .crc32c, limits) or {
		errors.destroy_error(err)
		assert false
		0
	}
	mut dec, consumed := decode_wire_frame(buf[..n], .crc32c, limits) or {
		errors.destroy_error(err)
		assert false
		Frame{}, 0
	}
	defer {
		dec.destroy()
	}
	assert consumed == n
	assert dec.kind == 3
	assert dec.flags == 1
	assert dec.sequence == 42
	assert dec.payload == payload

	// Flip a byte and verify corrupt frame rejection
	buf[n - 1] ^= u8(0x01)
	if mut bad, _ := decode_wire_frame(buf[..n], .crc32c, limits) {
		bad.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_corrupt_frame
		errors.destroy_error(err)
	}
}

fn test_wire_frame_encoding_matches_codec_with_overlapping_payload() ! {
	limits := FrameLimits{
		max_frame_bytes:  64
		max_header_bytes: 16
	}
	codec_limits := codec.Limits{
		max_frame_bytes:   64
		max_nesting_depth: 1
		max_elements:      1
		max_string_bytes:  64
	}
	mut want := []u8{len: 64}
	mut dst := []u8{len: 64}
	inner := [u8(0x12), 0x34, 0x56, 0x78, 1, 2, 3, 4, 5, 6, 7, 8, 0xde, 0xad, 0xbe, 0xef]
	defer {
		unsafe {
			want.free()
			dst.free()
			inner.free()
		}
	}
	policies := [codec.ChecksumPolicy.crc32c, .none_checksum]!
	for policy in policies {
		// The source overlaps both the header and the new payload position.
		copy(mut dst[22..26], inner[12..])
		frame := Frame{
			kind:     0x1234
			flags:    0x5678
			sequence: 0x0102030405060708
			payload:  unsafe { dst[22..26] }
		}
		expected := codec.encode_frame_into(mut want, inner, policy, codec_limits)!
		n := encode_wire_frame_into(frame, mut dst, policy, limits)!
		assert n == expected
		assert dst[..n] == want[..expected]
	}
}

fn test_wire_connection_lifecycle_tls_and_reconnect() {
	mut mc, clk := make_test_clock() or {
		errors.destroy_error(err)
		assert false
		return
	}
	defer {
		mc.destroy()
	}
	schemes := ['mqtts', 'mqtt']
	defer {
		unsafe { (&array(&schemes)).free() }
	}
	mut ep := parse_endpoint('mqtts://broker.acme.test:8883/v1', schemes, 128) or {
		errors.destroy_error(err)
		assert false
		Endpoint{}
	}
	defer {
		ep.destroy()
	}

	// Secure scheme rejects plaintext TLS policy
	mut root := bctx.background()
	mut st := MockTransport{}
	provider := TransportProviderRef{
		self:         &st
		connect_fn:   mock_connect
		send_fn:      mock_send
		recv_fn:      mock_recv
		close_fn:     mock_close
		supports_tls: true
		name:         'mock-tls'
	}
	if mut bad := connect(mut root, SessionConfig{
		endpoint:  ep
		tls:       TlsPolicy{
			mode: .disabled_plaintext_only
		}
		limits:    FrameLimits{
			max_frame_bytes:  128
			max_header_bytes: 32
		}
		reconnect: ReconnectPolicy{
			mode: .never
		}
		clock:     clk
	}, provider)
	{
		bad.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_tls_required
		errors.destroy_error(err)
	}

	// Non-TLS provider rejected when strict TLS required
	non_tls_provider := TransportProviderRef{
		self:         &st
		connect_fn:   mock_connect
		send_fn:      mock_send
		recv_fn:      mock_recv
		close_fn:     mock_close
		supports_tls: false
		name:         'mock-plain'
	}
	if mut bad2 := connect(mut root, SessionConfig{
		endpoint:  ep
		tls:       make_strict_tls()
		limits:    FrameLimits{
			max_frame_bytes:  128
			max_header_bytes: 32
		}
		reconnect: ReconnectPolicy{
			mode: .never
		}
		clock:     clk
	}, non_tls_provider)
	{
		bad2.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_tls_required
		errors.destroy_error(err)
	}

	mut conn := connect(mut root, SessionConfig{
		endpoint:  ep
		tls:       make_strict_tls()
		limits:    FrameLimits{
			max_frame_bytes:  32
			max_header_bytes: 16
		}
		reconnect: ReconnectPolicy{
			mode: .never
		}
		clock:     clk
	}, provider) or {
		errors.destroy_error(err)
		assert false
		Connection{}
	}
	defer {
		conn.destroy()
	}
	assert conn.state() == .connected

	mut p := [u8(1), 2, 3]
	defer {
		unsafe { p.free() }
	}
	mut f := new_frame(1, 0, 1, p) or {
		errors.destroy_error(err)
		assert false
		Frame{}
	}
	defer {
		f.destroy()
	}
	sent := conn.send(mut root, f) or {
		errors.destroy_error(err)
		assert false
		0
	}
	assert sent == 15
	assert conn.frames_sent() == 1

	mut rcv := conn.receive(mut root) or {
		errors.destroy_error(err)
		assert false
		Frame{}
	}
	defer {
		rcv.destroy()
	}
	assert rcv.sequence == 11
	assert conn.frames_received() == 1

	// Oversized receive rejected
	st.oversize_recv = true
	if mut bad_f := conn.receive(mut root) {
		bad_f.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	st.oversize_recv = false

	// Reconnect forbidden under .never
	if _, _ := conn.next_reconnect_delay_ns(1, 1) {
		assert false
	} else {
		assert errors.code_of(err) == err_reconnect_forbidden
		errors.destroy_error(err)
	}
	if _ := conn.reconnect(mut root) {
		assert false
	} else {
		assert errors.code_of(err) == err_reconnect_forbidden
		errors.destroy_error(err)
	}

	// Canceled context skips transport
	mut cancel_ctx, mut cancel_fn := bctx.with_cancel(mut root, bctx.ContextOptions{
		max_callbacks: 4
		max_children:  4
	}) or {
		errors.destroy_error(err)
		assert false
		return
	}
	defer {
		cancel_fn.close()
		cancel_ctx.destroy()
	}
	cancel_fn.cancel()
	before_send := st.send_calls
	if _ := conn.send(mut cancel_ctx, f) {
		assert false
	} else {
		assert errors.code_of(err) == err_canceled
		errors.destroy_error(err)
	}
	assert st.send_calls == before_send

	conn.close() or {
		errors.destroy_error(err)
		assert false
	}
	assert conn.state() == .closed
	if _ := conn.send(mut root, f) {
		assert false
	} else {
		assert errors.code_of(err) == err_closed
		errors.destroy_error(err)
	}

	// Backoff reconnect works when configured
	mut conn2 := connect(mut root, SessionConfig{
		endpoint:  ep
		tls:       make_strict_tls()
		limits:    FrameLimits{
			max_frame_bytes:  64
			max_header_bytes: 16
		}
		reconnect: ReconnectPolicy{
			mode:  .backoff
			retry: resilience.RetryPolicy{
				max_attempts:  3
				base_delay_ns: 1000
				max_delay_ns:  8000
				backoff:       .exponential
				jitter:        .none
				idempotency:   .idempotent_only
				seed:          7
				clock:         clk.mono_source()
				poll_step:     time.millisecond
			}
		}
		clock:     clk
	}, provider) or {
		errors.destroy_error(err)
		assert false
		Connection{}
	}
	defer {
		conn2.destroy()
	}
	delay, _ := conn2.next_reconnect_delay_ns(1, 7) or {
		errors.destroy_error(err)
		assert false
		u64(0), u64(0)
	}
	assert delay == 1000
	if _ := conn2.reconnect(mut root) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}
	conn2.mtx.lock()
	conn2.cur_state = .disconnected
	conn2.mtx.unlock()
	conn2.reconnect(mut root) or {
		errors.destroy_error(err)
		assert false
	}
	assert conn2.state() == .connected

	// Egress authorization smoke check (denied when no capability granted)
	mut reg := capabilities.new_registry(capabilities.RegistryConfig{
		max_capabilities:     8
		max_delegation_depth: 2
		clock:                clk
	}) or {
		errors.destroy_error(err)
		assert false
		return
	}
	defer {
		reg.destroy()
	}
	cap := capabilities.NetworkEgressCapability{}
	if _ := ep.authorize_egress(mut reg, &cap) {
		assert false
	} else {
		assert errors.code_of(err) == err_egress_denied
		errors.destroy_error(err)
	}
}

struct ClosingReconnectMock {
mut:
	conn_ptr    &Connection = unsafe { nil }
	close_calls int
}

fn closing_mock_connect(self voidptr, mut ctx bctx.Context, ep &Endpoint, tls &TlsPolicy) ! {
	_ = ctx
	_ = ep
	_ = tls
	mut st := unsafe { &ClosingReconnectMock(self) }
	if st.conn_ptr != unsafe { nil } {
		st.conn_ptr.mtx.lock()
		st.conn_ptr.cur_state = .closed
		st.conn_ptr.mtx.unlock()
	}
}

fn closing_mock_send(self voidptr, mut ctx bctx.Context, frame &Frame) !int {
	_ = self
	_ = ctx
	return frame.payload.len
}

fn closing_mock_recv(self voidptr, mut ctx bctx.Context, limits FrameLimits) !Frame {
	_ = self
	_ = ctx
	_ = limits
	return new_frame(1, 0, 1, []u8{})
}

fn closing_mock_close(self voidptr) ! {
	mut st := unsafe { &ClosingReconnectMock(self) }
	st.close_calls++
}

fn test_wire_connect_and_reconnect_preserve_terminal_tls_errors() ! {
	mut mc, clk := make_test_clock()!
	defer {
		mc.destroy()
	}
	schemes := ['https']
	defer {
		unsafe { (&array(&schemes)).free() }
	}
	mut ep := parse_endpoint('https://example.com/ws', schemes, 128)!
	defer {
		ep.destroy()
	}
	mut root := bctx.background()
	mut mock := MockTransport{}
	provider := TransportProviderRef{
		self:         &mock
		name:         'mock'
		supports_tls: true
		connect_fn:   mock_connect
		send_fn:      mock_send
		recv_fn:      mock_recv
		close_fn:     mock_close
	}
	cfg := SessionConfig{
		endpoint:  ep
		tls:       make_strict_tls()
		limits:    FrameLimits{
			max_frame_bytes:  64
			max_header_bytes: 16
		}
		reconnect: ReconnectPolicy{
			mode:  .backoff
			retry: resilience.RetryPolicy{
				max_attempts:  3
				base_delay_ns: 1000
				max_delay_ns:  8000
				backoff:       .exponential
				jitter:        .none
				idempotency:   .idempotent_only
				seed:          7
				clock:         clk.mono_source()
				poll_step:     time.millisecond
			}
		}
		clock:     clk
	}
	provider_codes := [err_peer_verification_failed, err_trust_store_unavailable,
		err_tls_requirement_unsupported, err_egress_denied]!
	for code in provider_codes {
		mock.connect_error = code
		mock.connect_calls = 0
		if mut unexpected := connect(mut root, cfg, provider) {
			unexpected.destroy()
			assert false
		} else {
			if code == err_egress_denied {
				assert errors.code_of(err) == err_provider_failed
				assert err.msg() == 'transport provider connect failed'
			} else {
				assert errors.code_of(err) == code
				assert err.msg() == 'mock terminal TLS failure'
			}
			errors.destroy_error(err)
		}
		assert mock.connect_calls == 1
	}
	mock.connect_error = 0
	mut conn := connect(mut root, cfg, provider)!
	defer {
		conn.destroy()
	}
	conn.cur_state = .disconnected
	for code in provider_codes {
		mock.connect_calls = 0
		mock.connect_error = code
		if _ := conn.reconnect(mut root) {
			assert false
		} else {
			if code == err_egress_denied {
				assert errors.code_of(err) == err_provider_failed
				assert err.msg() == 'transport provider reconnect failed'
			} else {
				assert errors.code_of(err) == code
				assert err.msg() == 'mock terminal TLS failure'
			}
			errors.destroy_error(err)
		}
		assert mock.connect_calls == 1
		assert conn.state() == .disconnected
	}
}

fn test_wire_cloned_trust_store_id_and_reconnect_state_gating() {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 1000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut root := bctx.background()
	schemes := ['https']
	defer {
		unsafe { (&array(&schemes)).free() }
	}
	mut ep := parse_endpoint('https://example.com/ws', schemes, 128)!
	defer {
		ep.destroy()
	}

	mut dyn_id := 'root-ca-1'.clone()
	mut mock := MockTransport{}
	provider := TransportProviderRef{
		self:         &mock
		name:         'mock'
		supports_tls: true
		connect_fn:   mock_connect
		send_fn:      mock_send
		recv_fn:      mock_recv
		close_fn:     mock_close
	}
	mut conn := connect(mut root, SessionConfig{
		endpoint:  ep
		tls:       TlsPolicy{
			mode:            .verify_strict
			min_version:     .tls_1_3
			verify_hostname: true
			trust_store_id:  dyn_id
		}
		limits:    FrameLimits{
			max_frame_bytes:  64
			max_header_bytes: 16
		}
		reconnect: ReconnectPolicy{
			mode:  .backoff
			retry: resilience.RetryPolicy{
				max_attempts:  3
				base_delay_ns: 1000
				max_delay_ns:  8000
				backoff:       .exponential
				jitter:        .none
				idempotency:   .idempotent_only
				seed:          7
				clock:         clk.mono_source()
				poll_step:     time.millisecond
			}
		}
		clock:     clk
	}, provider)!
	unsafe { dyn_id.free() }
	assert conn.cfg.tls.trust_store_id == 'root-ca-1'
	conn.destroy()
	conn.destroy()

	// Concurrent close during reconnect must close newly connected provider and return err_closed.
	mut crm := &ClosingReconnectMock{}
	defer {
		unsafe { free(crm) }
	}
	c_provider := TransportProviderRef{
		self:         crm
		name:         'closing-mock'
		supports_tls: true
		connect_fn:   closing_mock_connect
		send_fn:      closing_mock_send
		recv_fn:      closing_mock_recv
		close_fn:     closing_mock_close
	}
	tmp_conn2 := connect(mut root, SessionConfig{
		endpoint:  ep
		tls:       make_strict_tls()
		limits:    FrameLimits{
			max_frame_bytes:  64
			max_header_bytes: 16
		}
		reconnect: ReconnectPolicy{
			mode:  .backoff
			retry: resilience.RetryPolicy{
				max_attempts:  3
				base_delay_ns: 1000
				max_delay_ns:  8000
				backoff:       .exponential
				jitter:        .none
				idempotency:   .idempotent_only
				seed:          7
				clock:         clk.mono_source()
				poll_step:     time.millisecond
			}
		}
		clock:     clk
	}, c_provider)!
	mut conn2 := &Connection{}
	unsafe {
		*conn2 = tmp_conn2
	}
	defer {
		conn2.destroy()
		unsafe { free(conn2) }
	}
	conn2.mtx.lock()
	conn2.cur_state = .disconnected
	conn2.mtx.unlock()
	crm.conn_ptr = conn2
	if _ := conn2.reconnect(mut root) {
		assert false
	} else {
		assert errors.code_of(err) == err_closed
		errors.destroy_error(err)
	}
	assert crm.close_calls == 1
}

fn test_wire_ipv6_literal_validation() ! {
	schemes := ['https']
	defer {
		unsafe { (&array(&schemes)).free() }
	}
	mut ok_ep := parse_endpoint('https://[2001:db8::1]:8443/v1', schemes, 128)!
	defer {
		ok_ep.destroy()
	}
	assert ok_ep.host == '[2001:db8::1]' && ok_ep.port == 8443
	if _ := parse_endpoint('https://[not-an-ip]:443/', schemes, 128) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_uri
		errors.destroy_error(err)
	}
	if _ := parse_endpoint('https://[deadbeef]:443/', schemes, 128) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_uri
		errors.destroy_error(err)
	}
}

struct SyncMockTransport {
mut:
	mtx        &sync.Mutex = unsafe { nil }
	send_calls int
	recv_calls int
}

fn sync_mock_connect(self voidptr, mut ctx bctx.Context, ep &Endpoint, tls &TlsPolicy) ! {
	_ = self
	_ = ctx
	_ = ep
	_ = tls
}

fn sync_mock_send(self voidptr, mut ctx bctx.Context, frame &Frame) !int {
	_ = ctx
	mut st := unsafe { &SyncMockTransport(self) }
	st.mtx.lock()
	st.send_calls++
	st.mtx.unlock()
	return frame.payload.len + 12
}

fn sync_mock_recv(self voidptr, mut ctx bctx.Context, limits FrameLimits) !Frame {
	_ = ctx
	_ = limits
	mut st := unsafe { &SyncMockTransport(self) }
	st.mtx.lock()
	st.recv_calls++
	st.mtx.unlock()
	mut payload := [u8(1), 2, 3, 4]
	defer {
		unsafe { payload.free() }
	}
	return new_frame(1, 0, 1, payload)
}

fn sync_mock_close(self voidptr) ! {
	_ = self
}

struct ConnWorkerArgs {
mut:
	conn  &Connection = unsafe { nil }
	iters int
	ok    bool
}

fn conn_send_recv_worker(args &ConnWorkerArgs) {
	mut a := unsafe { args }
	mut root := bctx.background()
	mut payload := [u8(0xaa), 0xbb]
	defer {
		unsafe { payload.free() }
	}
	for i := 0; i < a.iters; i++ {
		mut frame := new_frame(1, 0, u64(i + 1), payload) or {
			errors.destroy_error(err)
			return
		}
		_ = a.conn.send(mut root, frame) or {
			frame.destroy()
			errors.destroy_error(err)
			return
		}
		frame.destroy()
		mut rx := a.conn.receive(mut root) or {
			errors.destroy_error(err)
			return
		}
		rx.destroy()
		_ = a.conn.state()
		_ = a.conn.frames_sent()
		_ = a.conn.frames_received()
	}
	a.ok = true
}

fn test_wire_connection_concurrent_send_recv_tsan() ! {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 1000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut root := bctx.background()
	schemes := ['https']
	defer {
		unsafe { (&array(&schemes)).free() }
	}
	mut ep := parse_endpoint('https://example.com/ws', schemes, 128)!
	defer {
		ep.destroy()
	}
	mut tmtx := &sync.Mutex{}
	tmtx.init()
	mut mock := &SyncMockTransport{
		mtx: tmtx
	}
	defer {
		tmtx.destroy()
		unsafe {
			free(tmtx)
			free(mock)
		}
	}
	provider := TransportProviderRef{
		self:         voidptr(mock)
		name:         'sync-mock'
		supports_tls: true
		connect_fn:   sync_mock_connect
		send_fn:      sync_mock_send
		recv_fn:      sync_mock_recv
		close_fn:     sync_mock_close
	}
	mut conn := &Connection{}
	conn_val := connect(mut root, SessionConfig{
		endpoint:  ep
		tls:       make_strict_tls()
		limits:    FrameLimits{
			max_frame_bytes:  64
			max_header_bytes: 16
		}
		reconnect: ReconnectPolicy{
			mode: .never
		}
		clock:     clk
	}, provider) or {
		unsafe { free(conn) }
		return err
	}
	unsafe {
		*conn = conn_val
	}
	defer {
		conn.destroy()
		unsafe { free(conn) }
	}

	mut w0 := &ConnWorkerArgs{
		conn:  conn
		iters: 20
	}
	mut w1 := &ConnWorkerArgs{
		conn:  conn
		iters: 20
	}
	mut w2 := &ConnWorkerArgs{
		conn:  conn
		iters: 20
	}
	defer {
		unsafe {
			free(w0)
			free(w1)
			free(w2)
		}
	}
	t0 := spawn conn_send_recv_worker(w0)
	t1 := spawn conn_send_recv_worker(w1)
	t2 := spawn conn_send_recv_worker(w2)
	t0.wait()
	t1.wait()
	t2.wait()

	assert w0.ok && w1.ok && w2.ok
	assert conn.state() == .connected
	assert conn.frames_sent() == 60
	assert conn.frames_received() == 60
	conn.close()!
	assert conn.state() == .closed
}

fn test_wire_secure_scheme_case_insensitive_and_host_delimiter_hardening() {
	assert is_secure_scheme_name('https')
	assert is_secure_scheme_name('HTTPS')
	assert is_secure_scheme_name('MqttS')
	assert is_secure_scheme_name('CoApS')
	assert is_secure_scheme_name('OPC.TLS')
	assert is_secure_scheme_name('GRPCS')
	assert is_secure_scheme_name('WSS')
	assert is_secure_scheme_name('TLS')
	assert is_secure_scheme_name('DTLS')
	assert !is_secure_scheme_name('http')
	assert !is_secure_scheme_name('HTTP')
	assert !is_secure_scheme_name('opc.tcp')

	schemes := ['https', 'http']
	defer {
		unsafe { (&array(&schemes)).free() }
	}
	bad_uris := [
		'https://evil.test\\good.test:443/v1',
		'https://foo[bar]:443/v1',
		'https://foo]bar:443/v1',
	]
	defer {
		unsafe { (&array(&bad_uris)).free() }
	}
	for bad_uri in bad_uris {
		if mut ep := parse_endpoint(bad_uri, schemes, 256) {
			ep.destroy()
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_uri
			errors.destroy_error(err)
		}
	}

	// Nil capability pointer in Endpoint.authorize_egress must fail closed with err_egress_denied.
	mut mc, clk := make_test_clock() or {
		errors.destroy_error(err)
		assert false
		return
	}
	defer {
		mc.destroy()
	}
	mut ep_ok := parse_endpoint('https://api.acme.test:443/v1', schemes, 256) or {
		errors.destroy_error(err)
		assert false
		Endpoint{}
	}
	defer {
		ep_ok.destroy()
	}
	mut reg := capabilities.new_registry(capabilities.RegistryConfig{
		max_capabilities:     4
		max_delegation_depth: 2
		clock:                clk
	}) or {
		errors.destroy_error(err)
		assert false
		return
	}
	defer {
		reg.destroy()
	}
	if _ := ep_ok.authorize_egress(mut reg, unsafe { nil }) {
		assert false
	} else {
		assert errors.code_of(err) == err_egress_denied
		errors.destroy_error(err)
	}
}
