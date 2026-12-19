module http

import base.clock
import base.context as bctx
import base.errors
import observe
import sync
import tasks.resilience
import time
import wire

struct MockHttpTransport {
mut:
	calls            int
	fail_first_n     int
	error_on_call    int
	round_trip_error int
	status_seq       []u16
	redirect_locs    []string
	last_has_auth    bool
	last_has_cookie  bool
	last_uri         string
}

fn mock_round_trip(self voidptr, mut ctx bctx.Context, req &Request, tls &wire.TlsPolicy, limits HttpLimits) !Response {
	_ = ctx
	_ = tls
	mut st := unsafe { &MockHttpTransport(self) }
	idx := st.calls
	st.calls++
	st.last_has_auth = req.header_value('Authorization') != none
	st.last_has_cookie = req.header_value('Cookie') != none
	if st.last_uri != '' {
		unsafe { st.last_uri.free() }
	}
	st.last_uri = req.uri.clone()

	if idx < st.fail_first_n {
		return errors.new_literal(err_provider_failed, .unavailable, 'transient transport error')
	}
	if st.calls == st.error_on_call {
		return errors.new_literal(st.round_trip_error, .unavailable, 'mock transport failure')
	}
	status := if idx < st.status_seq.len { st.status_seq[idx] } else { u16(200) }
	if idx < st.redirect_locs.len && st.redirect_locs[idx] != '' {
		mut hdrs := []Header{cap: 1}
		unsafe { hdrs.flags.set(.noslices) }
		hdrs << Header{
			name:  'Location'
			value: st.redirect_locs[idx]
		}
		defer {
			unsafe { hdrs.free() }
		}
		return new_response(status, hdrs, []u8{}, limits)
	}
	mut body := 'ok'.bytes()
	defer {
		unsafe { body.free() }
	}
	return new_response(status, []Header{}, body, limits)
}

struct MockStreamState {
mut:
	chunks [][]u8
	pos    int
}

fn mock_stream_read(self voidptr, mut ctx bctx.Context, mut dst []u8) !(int, bool) {
	ctx.check()!
	mut st := unsafe { &MockStreamState(self) }
	if st.pos >= st.chunks.len {
		return 0, true
	}
	chunk := st.chunks[st.pos]
	st.pos++
	n := if chunk.len < dst.len { chunk.len } else { dst.len }
	if n > 0 {
		unsafe { vmemcpy(dst.data, chunk.data, n) }
	}
	eof := st.pos >= st.chunks.len
	return n, eof
}

fn make_http_limits() HttpLimits {
	return HttpLimits{
		max_headers:      16
		max_header_bytes: 1024
		max_body_bytes:   256
		max_uri_bytes:    256
		max_redirects:    2
	}
}

fn make_http_clock() !(clock.ManualClock, observe.ClockRef) {
	mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 1000)!
	clk := observe.manual_clock_ref(mc)!
	return mc, clk
}

fn make_strict_tls() wire.TlsPolicy {
	return wire.TlsPolicy{
		mode:            .verify_strict
		min_version:     .tls_1_3
		verify_hostname: true
		trust_store_id:  'system-roots'
	}
}

fn make_retry_policy(clk observe.ClockRef) resilience.RetryPolicy {
	return resilience.RetryPolicy{
		max_attempts:  3
		base_delay_ns: 100
		max_delay_ns:  1000
		backoff:       .exponential
		jitter:        .none
		idempotency:   .idempotent_only
		seed:          42
		clock:         clk.mono_source()
		poll_step:     time.millisecond
	}
}

fn test_http_methods_limits_and_headers() {
	assert !has_builtin_socket_server()
	assert Method.get.is_idempotent()
	assert Method.head.is_idempotent()
	assert Method.put.is_idempotent()
	assert Method.delete.is_idempotent()
	assert Method.options.is_idempotent()
	assert !Method.post.is_idempotent()
	assert !Method.patch.is_idempotent()
	assert !Method.unset.is_idempotent()

	assert Method.post.name() == 'POST'
	assert Method.unset.name() == ''
	assert parse_method('GET')! == .get
	if _ := parse_method('get') {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_method
		errors.destroy_error(err)
	}

	if _ := (HttpLimits{}).validate() {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	limits := make_http_limits()
	mut req := new_request(.post, 'https://api.acme.test/items', limits) or {
		errors.destroy_error(err)
		assert false
		return
	}
	defer {
		req.destroy()
	}

	// CRLF injection rejected atomically
	if _ := req.with_header('X-Trace', 'ok\r\nX-Injected: evil') {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_header
		errors.destroy_error(err)
	}
	assert req.headers_count() == 0

	// NUL byte rejected
	if _ := req.with_header('X-Trace', 'a\x00b') {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_header
		errors.destroy_error(err)
	}

	// Smuggling: Content-Length + Transfer-Encoding rejected
	req.with_header('Content-Length', '5') or {
		errors.destroy_error(err)
		assert false
	}
	if _ := req.with_header('Transfer-Encoding', 'chunked') {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_header
		errors.destroy_error(err)
	}
	if _ := req.with_header('content-length', '10') {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_header
		errors.destroy_error(err)
	}
	assert req.headers_count() == 1
	assert (req.header_value('CONTENT-LENGTH') or { '' }) == '5'

	h0 := req.header_at(0)!
	assert h0.name == 'Content-Length'
	if _ := req.header_at(1) {
		assert false
	} else {
		assert errors.code_of(err) == err_out_of_bounds
		errors.destroy_error(err)
	}

	mut body := 'hello'.bytes()
	defer {
		unsafe { body.free() }
	}
	req.set_body(body)!
	assert req.body_bytes() == body
}

fn test_http_response_streaming_cap_and_cancel() {
	limits := HttpLimits{
		max_headers:      8
		max_header_bytes: 512
		max_body_bytes:   8
		max_uri_bytes:    128
		max_redirects:    0
	}
	mut c1 := '12345'.bytes()
	mut c2 := '67890'.bytes()
	defer {
		unsafe {
			c1.free()
			c2.free()
		}
	}
	mut st := MockStreamState{
		chunks: [c1, c2]
	}
	defer {
		unsafe { (&array(&st.chunks)).free() }
	}
	reader := BodyReaderRef{
		self:    &st
		read_fn: mock_stream_read
	}
	mut resp := new_streaming_response(200, []Header{}, reader, limits) or {
		errors.destroy_error(err)
		assert false
		return
	}
	defer {
		resp.destroy()
	}

	mut root := bctx.background()
	mut dst := []u8{len: 6, init: u8(0x5a)}
	defer {
		unsafe { dst.free() }
	}
	n1, eof1 := resp.read_body_into(mut root, mut dst) or {
		errors.destroy_error(err)
		assert false
		0, false
	}
	assert n1 == 5
	assert !eof1
	assert resp.body_bytes_read() == 5

	// Second chunk (5 bytes) overflows max_body_bytes=8 -> rejected without corrupting dst
	mut dst2 := []u8{len: 6, init: u8(0x5a)}
	defer {
		unsafe { dst2.free() }
	}
	if _, _ := resp.read_body_into(mut root, mut dst2) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	for b in dst2 {
		assert b == u8(0x5a)
	}
}

fn check_http_round_trip_error(mode RetryMode, method Method, key bool, redirect bool, provider_code int, expected int, expected_calls int) ! {
	mut mc, clk := make_http_clock()!
	defer {
		mc.destroy()
	}
	limits := make_http_limits()
	mut st := MockHttpTransport{
		error_on_call:    if redirect { 2 } else { 1 }
		round_trip_error: provider_code
		status_seq:       if redirect { [u16(302)] } else { []u16{} }
		redirect_locs:    if redirect { ['https://api.acme.test/final'] } else { []string{} }
	}
	defer {
		unsafe {
			st.status_seq.free()
			(&array(&st.redirect_locs)).free()
			st.last_uri.free()
		}
	}
	base_retry := make_retry_policy(clk)
	mut cli := new_client(ClientConfig{
		limits:          limits
		tls:             make_strict_tls()
		redirect_policy: .follow_same_origin
		retry_mode:      mode
		retry_policy:    resilience.RetryPolicy{
			...base_retry
			idempotency: if mode == .deduplicated_key {
				.deduplicated_key
			} else {
				.idempotent_only
			}
		}
		plaintext:       .forbid_plaintext
		clock:           clk
	}, HttpTransportRef{
		self:          &st
		round_trip_fn: mock_round_trip
		supports_tls:  true
		name:          'mock-http'
	})!
	defer {
		cli.destroy()
	}
	mut root := bctx.background()
	mut req := new_request(method, 'https://api.acme.test/start', limits)!
	defer {
		req.destroy()
	}
	if key {
		req.with_header('Idempotency-Key', 'submission-1')!
	}
	if mut r := cli.send(mut root, &req) {
		status := r.status_code
		r.destroy()
		assert expected == 0
		assert status == 200
	} else {
		assert expected != 0
		assert errors.code_of(err) == expected
		errors.destroy_error(err)
	}
	assert st.calls == expected_calls
	assert st.last_uri == if redirect {
		'https://api.acme.test/final'
	} else {
		'https://api.acme.test/start'
	}
}

fn test_http_terminal_tls_errors_preempt_retry_and_idempotency_on_each_hop() ! {
	source_codes := [wire.err_peer_verification_failed, wire.err_trust_store_unavailable,
		wire.err_tls_requirement_unsupported]!
	http_codes := [err_peer_verification_failed, err_trust_store_unavailable,
		err_tls_requirement_unsupported]!
	for i, expected in http_codes {
		codes := [source_codes[i], expected]!
		for code in codes {
			check_http_round_trip_error(.idempotent_only, .get, false, false, code, expected, 1)!
			check_http_round_trip_error(.idempotent_only, .post, false, false, code, expected, 1)!
			check_http_round_trip_error(.deduplicated_key, .post, false, false, code, expected, 1)!
			check_http_round_trip_error(.deduplicated_key, .post, true, false, code, expected, 1)!
			check_http_round_trip_error(.disabled, .get, false, false, code, expected, 1)!
			check_http_round_trip_error(.idempotent_only, .get, false, true, code, expected, 2)!
		}
	}
}

fn test_http_legacy_transport_error_still_obeys_retry_policy() ! {
	check_http_round_trip_error(.idempotent_only, .get, false, false, err_provider_failed, 0, 2)!
	check_http_round_trip_error(.deduplicated_key, .post, false, false, err_provider_failed,
		err_non_idempotent_retry, 1)!
	check_http_round_trip_error(.disabled, .get, false, false, err_provider_failed,
		err_provider_failed, 1)!
}

fn test_http_client_redirects_retries_and_tls() {
	mut mc, clk := make_http_clock() or {
		errors.destroy_error(err)
		assert false
		return
	}
	defer {
		mc.destroy()
	}
	limits := make_http_limits()

	// 1. HTTPS -> HTTP downgrade forbidden
	mut st1 := MockHttpTransport{
		status_seq:    [u16(302)]
		redirect_locs: ['http://api.acme.test/insecure']
	}
	defer {
		unsafe {
			st1.status_seq.free()
			(&array(&st1.redirect_locs)).free()
			if st1.last_uri != '' {
				st1.last_uri.free()
			}
		}
	}
	mut c1 := new_client(ClientConfig{
		limits:          limits
		tls:             make_strict_tls()
		redirect_policy: .follow_explicit_limit
		retry_mode:      .disabled
		plaintext:       .allow_plaintext
		max_middlewares: 2
		clock:           clk
	}, HttpTransportRef{
		self:          &st1
		round_trip_fn: mock_round_trip
		supports_tls:  true
		name:          'mock-http'
	})!
	defer {
		c1.destroy()
	}
	mut root := bctx.background()
	if mut bad_r := c1.get(mut root, 'https://api.acme.test/start') {
		bad_r.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_redirect_forbidden
		errors.destroy_error(err)
	}

	// 2. Max redirects exceeded
	mut st2 := MockHttpTransport{
		status_seq:    [u16(302), 302, 302]
		redirect_locs: [
			'https://api.acme.test/r1',
			'https://api.acme.test/r2',
			'https://api.acme.test/r3',
		]
	}
	defer {
		unsafe {
			st2.status_seq.free()
			(&array(&st2.redirect_locs)).free()
			if st2.last_uri != '' {
				st2.last_uri.free()
			}
		}
	}
	mut c2 := new_client(ClientConfig{
		limits:          limits
		tls:             make_strict_tls()
		redirect_policy: .follow_same_origin
		retry_mode:      .disabled
		plaintext:       .forbid_plaintext
		max_middlewares: 0
		clock:           clk
	}, HttpTransportRef{
		self:          &st2
		round_trip_fn: mock_round_trip
		supports_tls:  true
		name:          'mock-http'
	})!
	defer {
		c2.destroy()
	}
	if mut bad_r2 := c2.get(mut root, 'https://api.acme.test/r0') {
		bad_r2.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_too_many_redirects
		errors.destroy_error(err)
	}

	// 3. Cross-origin redirect strips Authorization & Cookie under .follow_explicit_limit
	mut st3 := MockHttpTransport{
		status_seq:    [u16(302), 200]
		redirect_locs: ['https://other.acme.test/final']
	}
	defer {
		unsafe {
			st3.status_seq.free()
			(&array(&st3.redirect_locs)).free()
			if st3.last_uri != '' {
				st3.last_uri.free()
			}
		}
	}
	mut c3 := new_client(ClientConfig{
		limits:          limits
		tls:             make_strict_tls()
		redirect_policy: .follow_explicit_limit
		retry_mode:      .disabled
		plaintext:       .forbid_plaintext
		max_middlewares: 0
		clock:           clk
	}, HttpTransportRef{
		self:          &st3
		round_trip_fn: mock_round_trip
		supports_tls:  true
		name:          'mock-http'
	})!
	defer {
		c3.destroy()
	}
	mut auth_req := new_request(.get, 'https://api.acme.test/start', limits)!
	defer {
		auth_req.destroy()
	}
	auth_req.with_header('Authorization', 'Bearer secret')!
	auth_req.with_header('Cookie', 'sid=123')!
	mut ok_r3 := c3.send(mut root, &auth_req)!
	ok_r3.destroy()
	assert !st3.last_has_auth
	assert !st3.last_has_cookie

	// 4. Non-idempotent POST retry blocked under .idempotent_only, GET retried to 200
	mut st4 := MockHttpTransport{
		status_seq: [u16(503), 200]
	}
	defer {
		unsafe {
			st4.status_seq.free()
			if st4.last_uri != '' {
				st4.last_uri.free()
			}
		}
	}
	mut c4 := new_client(ClientConfig{
		limits:          limits
		tls:             make_strict_tls()
		redirect_policy: .forbid
		retry_mode:      .idempotent_only
		retry_policy:    make_retry_policy(clk)
		plaintext:       .forbid_plaintext
		max_middlewares: 0
		clock:           clk
	}, HttpTransportRef{
		self:          &st4
		round_trip_fn: mock_round_trip
		supports_tls:  true
		name:          'mock-http'
	})!
	defer {
		c4.destroy()
	}
	mut post_req := new_request(.post, 'https://api.acme.test/submit', limits)!
	defer {
		post_req.destroy()
	}
	if mut bad_p := c4.send(mut root, &post_req) {
		bad_p.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_non_idempotent_retry
		errors.destroy_error(err)
	}
	assert st4.calls == 1

	st4.calls = 0
	mut get_resp := c4.get(mut root, 'https://api.acme.test/ping')!
	defer {
		get_resp.destroy()
	}
	assert get_resp.status_code == 200
	assert st4.calls == 2

	// 5. Canceled context skips transport
	mut cancel_ctx, mut cancel_fn := bctx.with_cancel(mut root, bctx.ContextOptions{
		max_callbacks: 4
		max_children:  4
	})!
	defer {
		cancel_fn.close()
		cancel_ctx.destroy()
	}
	cancel_fn.cancel()
	before_calls := st4.calls
	if mut bad_c := c4.get(mut cancel_ctx, 'https://api.acme.test/ping') {
		bad_c.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_canceled
		errors.destroy_error(err)
	}
	assert st4.calls == before_calls
}

fn ping_handler(mut ctx bctx.Context, req &Request, user_data voidptr) !Response {
	_ = ctx
	_ = req
	_ = user_data
	mut body := 'pong'.bytes()
	defer {
		unsafe { body.free() }
	}
	return new_response(200, []Header{}, body, make_http_limits())
}

fn test_http_server_dispatch_and_shutdown() {
	mut mc, clk := make_http_clock() or {
		errors.destroy_error(err)
		assert false
		return
	}
	defer {
		mc.destroy()
	}
	limits := make_http_limits()
	mut srv := new_server(ServerConfig{
		max_concurrent_requests: 2
		max_routes:              2
		limits:                  limits
		shutdown_grace_ns:       1_000_000
		clock:                   clk
	})!
	defer {
		srv.destroy()
	}
	srv.handle(.get, '/ping', ping_handler, unsafe { nil })!
	if _ := srv.handle(.get, '/ping', ping_handler, unsafe { nil }) {
		assert false
	} else {
		assert errors.code_of(err) == err_route_conflict
		errors.destroy_error(err)
	}
	srv.handle(.post, '/echo', ping_handler, unsafe { nil })!
	if _ := srv.handle(.get, '/extra', ping_handler, unsafe { nil }) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	mut root := bctx.background()
	mut req := new_request(.get, 'https://api.acme.test/ping?x=1', limits)!
	defer {
		req.destroy()
	}
	mut resp := srv.dispatch(mut root, &req)!
	assert resp.status_code == 200
	resp.destroy()
	assert srv.in_flight() == 0

	mut miss_req := new_request(.get, 'https://api.acme.test/missing', limits)!
	defer {
		miss_req.destroy()
	}
	if mut bad := srv.dispatch(mut root, &miss_req) {
		bad.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_route_not_found
		errors.destroy_error(err)
	}

	srv.shutdown(mut root)!
	assert srv.is_shutting_down()
	if mut after := srv.dispatch(mut root, &req) {
		after.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_server_shutting_down
		errors.destroy_error(err)
	}
}

fn public_handler(mut ctx bctx.Context, req &Request, user_data voidptr) !Response {
	_ = ctx
	_ = req
	_ = user_data
	mut body := 'public'.bytes()
	defer {
		unsafe { body.free() }
	}
	return new_response(200, []Header{}, body, make_http_limits())
}

fn admin_handler(mut ctx bctx.Context, req &Request, user_data voidptr) !Response {
	_ = ctx
	_ = req
	_ = user_data
	mut body := 'admin'.bytes()
	defer {
		unsafe { body.free() }
	}
	return new_response(200, []Header{}, body, make_http_limits())
}

fn oversized_handler(mut ctx bctx.Context, req &Request, user_data voidptr) !Response {
	_ = ctx
	_ = req
	_ = user_data
	big_limits := HttpLimits{
		max_headers:      16
		max_header_bytes: 1024
		max_body_bytes:   1024
		max_uri_bytes:    256
		max_redirects:    2
	}
	mut body := []u8{len: 512, init: `x`}
	defer {
		unsafe { body.free() }
	}
	return new_response(200, []Header{}, body, big_limits)
}

fn test_http_query_scheme_route_confusion() {
	mut mc, clk := make_http_clock() or {
		errors.destroy_error(err)
		assert false
		return
	}
	defer {
		mc.destroy()
	}
	limits := make_http_limits()
	mut srv := new_server(ServerConfig{
		max_concurrent_requests: 2
		max_routes:              4
		limits:                  limits
		shutdown_grace_ns:       1_000_000
		clock:                   clk
	})!
	defer {
		srv.destroy()
	}
	srv.handle(.get, '/public', public_handler, unsafe { nil })!
	srv.handle(.get, '/admin', admin_handler, unsafe { nil })!
	mut root := bctx.background()
	mut req := new_request(.get, '/public?next=http://x/admin', limits)!
	defer {
		req.destroy()
	}
	mut resp := srv.dispatch(mut root, &req)!
	defer {
		resp.destroy()
	}
	mut dst := []u8{len: 32}
	defer {
		unsafe { dst.free() }
	}
	n, _ := resp.read_body_into(mut root, mut dst)!
	got_str := dst[..n].bytestr()
	defer {
		unsafe { got_str.free() }
	}
	assert got_str == 'public'
}

struct RedirectInspectTransport {
mut:
	calls            int
	seen_method      Method
	seen_body_len    int
	seen_cl          bool
	seen_ct          bool
	seen_auth        bool
	seen_cookie      bool
	seen_proxy_auth  bool
	seen_idemp_key   bool
	return_oversized bool
}

fn redirect_inspect_round_trip(self voidptr, mut ctx bctx.Context, req &Request, tls &wire.TlsPolicy, limits HttpLimits) !Response {
	_ = ctx
	_ = tls
	mut st := unsafe { &RedirectInspectTransport(self) }
	idx := st.calls
	st.calls++
	if st.return_oversized {
		big_limits := HttpLimits{
			max_headers:      16
			max_header_bytes: 1024
			max_body_bytes:   1024
			max_uri_bytes:    256
			max_redirects:    2
		}
		mut big_body := []u8{len: 512, init: `y`}
		defer {
			unsafe { big_body.free() }
		}
		return new_response(200, []Header{}, big_body, big_limits)
	}
	if idx == 0 {
		mut hdrs := []Header{cap: 1}
		unsafe { hdrs.flags.set(.noslices) }
		hdrs << Header{
			name:  'Location'
			value: 'https://other.acme.test/target'
		}
		defer {
			unsafe { hdrs.free() }
		}
		return new_response(303, hdrs, []u8{}, limits)
	}
	st.seen_method = req.method
	st.seen_body_len = req.body_bytes().len
	st.seen_cl = req.header_value('Content-Length') != none
	st.seen_ct = req.header_value('Content-Type') != none
	st.seen_auth = req.header_value('Authorization') != none
	st.seen_cookie = req.header_value('Cookie') != none
	st.seen_proxy_auth = req.header_value('Proxy-Authorization') != none
	st.seen_idemp_key = req.header_value('Idempotency-Key') != none
	return new_response(200, []Header{}, []u8{}, limits)
}

fn test_http_redirect_303_and_cross_origin_strip_and_oversize_and_cl() {
	mut mc, clk := make_http_clock() or {
		errors.destroy_error(err)
		assert false
		return
	}
	defer {
		mc.destroy()
	}
	limits := make_http_limits()
	mut rt := RedirectInspectTransport{}
	mut client := new_client(ClientConfig{
		tls:             make_strict_tls()
		plaintext:       .forbid_plaintext
		redirect_policy: .follow_explicit_limit
		retry_mode:      .disabled
		limits:          limits
		max_middlewares: 2
		clock:           clk
	}, HttpTransportRef{
		self:          &rt
		supports_tls:  true
		round_trip_fn: redirect_inspect_round_trip
		name:          'mock-http'
	})!
	defer {
		client.destroy()
	}
	mut root := bctx.background()
	mut req := new_request(.post, 'https://api.acme.test/submit', limits)!
	defer {
		req.destroy()
	}
	mut body := 'hello'.bytes()
	defer {
		unsafe { body.free() }
	}
	req.set_body(body)!
	req.with_header('Content-Type', 'text/plain')!
	req.with_header('Content-Length', '5')!
	req.with_header('Authorization', 'Bearer secret')!
	req.with_header('Cookie', 'sid=1')!
	req.with_header('Proxy-Authorization', 'Basic x')!
	req.with_header('Idempotency-Key', 'k-1')!

	mut resp := client.send(mut root, &req)!
	assert resp.status_code == 200
	resp.destroy()
	assert rt.seen_method == .get
	assert rt.seen_body_len == 0
	assert !rt.seen_cl
	assert !rt.seen_ct
	assert !rt.seen_auth
	assert !rt.seen_cookie
	assert !rt.seen_proxy_auth
	assert !rt.seen_idemp_key

	// Oversized provider response rejected
	rt.return_oversized = true
	mut get_req := new_request(.get, 'https://api.acme.test/big', limits)!
	defer {
		get_req.destroy()
	}
	if mut bad := client.send(mut root, &get_req) {
		bad.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	// Oversized server handler response rejected
	mut srv := new_server(ServerConfig{
		max_concurrent_requests: 2
		max_routes:              2
		limits:                  limits
		shutdown_grace_ns:       1_000_000
		clock:                   clk
	})!
	defer {
		srv.destroy()
	}
	srv.handle(.get, '/big', oversized_handler, unsafe { nil })!
	mut srv_req := new_request(.get, '/big', limits)!
	defer {
		srv_req.destroy()
	}
	if mut bad_s := srv.dispatch(mut root, &srv_req) {
		bad_s.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}

	// Content-Length validation
	if _ := get_req.with_header('content-length', 'abc') {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_header
		errors.destroy_error(err)
	}
	if _ := get_req.with_header('Content-Length', '') {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_header
		errors.destroy_error(err)
	}
	get_req.with_header('Content-Length', '5')!
	if _ := get_req.validate(limits) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_header
		errors.destroy_error(err)
	}
}

struct ShutdownBarrier {
mut:
	mtx           &sync.Mutex = unsafe { nil }
	entered       bool
	release       bool
	shutdown_done bool
	shutdown_ok   bool
	shutdown_code int
	req_ok        bool
	req_status    u16
	req_err_code  int
}

fn new_shutdown_barrier() &ShutdownBarrier {
	mut mtx := &sync.Mutex{}
	mtx.init()
	return &ShutdownBarrier{
		mtx: mtx
	}
}

fn (mut b ShutdownBarrier) destroy() {
	if b.mtx != unsafe { nil } {
		b.mtx.destroy()
		unsafe { free(b.mtx) }
		b.mtx = unsafe { nil }
	}
}

const http_test_watchdog_ns = u64(5_000_000_000)

fn (mut b ShutdownBarrier) mark_entered() {
	b.mtx.lock()
	b.entered = true
	b.mtx.unlock()
}

fn (mut b ShutdownBarrier) wait_entered() bool {
	start := time.sys_mono_now()
	for {
		b.mtx.lock()
		done := b.entered
		b.mtx.unlock()
		if done {
			return true
		}
		now := time.sys_mono_now()
		if now >= start && (now - start) >= http_test_watchdog_ns {
			return false
		}
		time.sleep(100 * time.microsecond)
	}
	return false
}

fn (mut b ShutdownBarrier) set_release() {
	b.mtx.lock()
	b.release = true
	b.mtx.unlock()
}

fn (mut b ShutdownBarrier) wait_release() bool {
	start := time.sys_mono_now()
	for {
		b.mtx.lock()
		done := b.release
		b.mtx.unlock()
		if done {
			return true
		}
		now := time.sys_mono_now()
		if now >= start && (now - start) >= http_test_watchdog_ns {
			return false
		}
		time.sleep(100 * time.microsecond)
	}
	return false
}

fn wait_shutting_down(mut srv Server) bool {
	start := time.sys_mono_now()
	for {
		if srv.is_shutting_down() {
			return true
		}
		now := time.sys_mono_now()
		if now >= start && (now - start) >= http_test_watchdog_ns {
			return false
		}
		time.sleep(100 * time.microsecond)
	}
	return false
}

fn (mut b ShutdownBarrier) is_shutdown_done() bool {
	b.mtx.lock()
	done := b.shutdown_done
	b.mtx.unlock()
	return done
}

fn blocking_shutdown_handler(mut ctx bctx.Context, req &Request, user_data voidptr) !Response {
	_ = ctx
	_ = req
	mut b := unsafe { &ShutdownBarrier(user_data) }
	b.mark_entered()
	if !b.wait_release() {
		return errors.new_literal(err_deadline_exceeded, .timeout, 'shutdown barrier wait_release watchdog expired')
	}
	mut body := 'done'.bytes()
	defer {
		unsafe { body.free() }
	}
	return new_response(200, []Header{}, body, make_http_limits())
}

struct ShutdownDispatchArgs {
	srv     &Server
	req     &Request
	barrier &ShutdownBarrier
}

fn inflight_dispatch_worker(args ShutdownDispatchArgs) {
	mut srv := unsafe { args.srv }
	mut b := unsafe { args.barrier }
	mut ctx := bctx.background()
	if mut resp := srv.dispatch(mut ctx, args.req) {
		status := resp.status_code
		resp.destroy()
		b.mtx.lock()
		b.req_ok = true
		b.req_status = status
		b.mtx.unlock()
	} else {
		code := errors.code_of(err)
		errors.destroy_error(err)
		b.mtx.lock()
		b.req_ok = false
		b.req_err_code = code
		b.mtx.unlock()
	}
}

struct ShutdownWorkerArgs {
	srv     &Server
	barrier &ShutdownBarrier
}

fn shutdown_wait_worker(args ShutdownWorkerArgs) {
	mut srv := unsafe { args.srv }
	mut b := unsafe { args.barrier }
	mut ctx := bctx.background()
	if _ := srv.shutdown(mut ctx) {
		b.mtx.lock()
		b.shutdown_done = true
		b.shutdown_ok = true
		b.shutdown_code = 0
		b.mtx.unlock()
	} else {
		code := errors.code_of(err)
		errors.destroy_error(err)
		b.mtx.lock()
		b.shutdown_done = true
		b.shutdown_ok = false
		b.shutdown_code = code
		b.mtx.unlock()
	}
}

fn test_http_server_shutdown_grace_expiry() ! {
	mut mc, clk := make_http_clock()!
	defer {
		mc.destroy()
	}
	limits := make_http_limits()
	mut srv := &Server{}
	srv_val := new_server(ServerConfig{
		max_concurrent_requests: 2
		max_routes:              2
		limits:                  limits
		shutdown_grace_ns:       1_000_000
		clock:                   clk
	}) or {
		unsafe { free(srv) }
		return err
	}
	unsafe {
		*srv = srv_val
	}
	defer {
		srv.destroy()
		unsafe { free(srv) }
	}
	mut barrier := new_shutdown_barrier()
	defer {
		barrier.destroy()
		unsafe { free(barrier) }
	}
	srv.handle(.get, '/slow', blocking_shutdown_handler, voidptr(barrier))!

	mut slow_req := &Request{}
	slow_req_val := new_request(.get, 'https://api.acme.test/slow', limits) or {
		unsafe { free(slow_req) }
		return err
	}
	unsafe {
		*slow_req = slow_req_val
	}
	defer {
		slow_req.destroy()
		unsafe { free(slow_req) }
	}
	mut new_req := new_request(.get, 'https://api.acme.test/slow', limits)!
	defer {
		new_req.destroy()
	}

	// Start a real in-flight request and wait deterministically until the handler is executing.
	t_req := spawn inflight_dispatch_worker(ShutdownDispatchArgs{
		srv:     srv
		req:     slow_req
		barrier: barrier
	})
	if !barrier.wait_entered() {
		barrier.set_release()
		t_req.wait()
		assert false
	}
	if srv.in_flight() != 1 {
		barrier.set_release()
		t_req.wait()
		assert false
	}

	// Start shutdown() concurrently and wait until s.shutting_down is published under s.mtx,
	// which happens strictly after shutdown() captures start_mono from the manual clock.
	t_sd := spawn shutdown_wait_worker(ShutdownWorkerArgs{
		srv:     srv
		barrier: barrier
	})
	if !wait_shutting_down(mut srv) {
		mc.advance(2_000_000) or { errors.destroy_error(err) }
		barrier.set_release()
		t_sd.wait()
		t_req.wait()
		assert false
	}

	// While the original request is still in-flight and shutdown() is waiting, a simultaneous
	// new request must be rejected immediately with err_server_shutting_down.
	mut root := bctx.background()
	mut rejected_code := 0
	if mut resp := srv.dispatch(mut root, &new_req) {
		resp.destroy()
	} else {
		rejected_code = errors.code_of(err)
		errors.destroy_error(err)
	}
	still_waiting := !barrier.is_shutdown_done()

	// Advance manual clock strictly past shutdown_grace_ns after start_mono is captured.
	adv_ok := if _ := mc.advance(2_000_000) {
		true
	} else {
		errors.destroy_error(err)
		false
	}
	t_sd.wait()

	// Unblock and drain the real in-flight handler cleanly before assertions/teardown.
	barrier.set_release()
	t_req.wait()

	assert rejected_code == err_server_shutting_down
	assert still_waiting
	assert adv_ok
	assert barrier.shutdown_done
	assert !barrier.shutdown_ok
	assert barrier.shutdown_code == err_deadline_exceeded
	assert barrier.req_ok
	assert barrier.req_status == 200
	assert srv.in_flight() == 0
}

fn test_http_server_shutdown_graceful_drain_rejects_new_requests() ! {
	mut mc, clk := make_http_clock()!
	defer {
		mc.destroy()
	}
	limits := make_http_limits()
	mut srv := &Server{}
	srv_val := new_server(ServerConfig{
		max_concurrent_requests: 2
		max_routes:              2
		limits:                  limits
		shutdown_grace_ns:       1_000_000
		clock:                   clk
	}) or {
		unsafe { free(srv) }
		return err
	}
	unsafe {
		*srv = srv_val
	}
	defer {
		srv.destroy()
		unsafe { free(srv) }
	}
	mut barrier := new_shutdown_barrier()
	defer {
		barrier.destroy()
		unsafe { free(barrier) }
	}
	srv.handle(.get, '/slow', blocking_shutdown_handler, voidptr(barrier))!

	mut slow_req := &Request{}
	slow_req_val := new_request(.get, 'https://api.acme.test/slow', limits) or {
		unsafe { free(slow_req) }
		return err
	}
	unsafe {
		*slow_req = slow_req_val
	}
	defer {
		slow_req.destroy()
		unsafe { free(slow_req) }
	}
	mut new_req := new_request(.get, 'https://api.acme.test/slow', limits)!
	defer {
		new_req.destroy()
	}

	t_req := spawn inflight_dispatch_worker(ShutdownDispatchArgs{
		srv:     srv
		req:     slow_req
		barrier: barrier
	})
	if !barrier.wait_entered() {
		barrier.set_release()
		t_req.wait()
		assert false
	}
	if srv.in_flight() != 1 {
		barrier.set_release()
		t_req.wait()
		assert false
	}

	t_sd := spawn shutdown_wait_worker(ShutdownWorkerArgs{
		srv:     srv
		barrier: barrier
	})
	if !wait_shutting_down(mut srv) {
		mc.advance(2_000_000) or { errors.destroy_error(err) }
		barrier.set_release()
		t_sd.wait()
		t_req.wait()
		assert false
	}

	mut root := bctx.background()
	mut rejected_code := 0
	if mut resp := srv.dispatch(mut root, &new_req) {
		resp.destroy()
	} else {
		rejected_code = errors.code_of(err)
		errors.destroy_error(err)
	}

	// Advancing within grace must keep shutdown waiting until the in-flight request completes.
	adv_ok := if _ := mc.advance(500_000) {
		true
	} else {
		errors.destroy_error(err)
		false
	}
	still_waiting := !barrier.is_shutdown_done()

	barrier.set_release()
	t_req.wait()
	t_sd.wait()

	assert rejected_code == err_server_shutting_down
	assert adv_ok
	assert still_waiting
	assert barrier.shutdown_done
	assert barrier.shutdown_ok
	assert barrier.shutdown_code == 0
	assert barrier.req_ok
	assert barrier.req_status == 200
	assert srv.in_flight() == 0
}

struct OverloadProbe {
mut:
	srv           &Server = unsafe { nil }
	saw_overload  bool
	overload_code int
}

fn overload_probe_handler(mut ctx bctx.Context, req &Request, user_data voidptr) !Response {
	mut probe := unsafe { &OverloadProbe(user_data) }
	if _ := probe.srv.dispatch(mut ctx, req) {
		probe.saw_overload = false
	} else {
		probe.saw_overload = true
		probe.overload_code = errors.code_of(err)
		errors.destroy_error(err)
	}
	return new_response(200, []Header{}, []u8{}, make_http_limits())
}

fn test_http_server_enforces_exact_max_concurrent_requests() ! {
	mut mc, clk := make_http_clock()!
	defer {
		mc.destroy()
	}
	limits := make_http_limits()
	mut srv := new_server(ServerConfig{
		max_concurrent_requests: 1
		max_routes:              4
		limits:                  limits
		shutdown_grace_ns:       1_000_000
		clock:                   clk
	})!
	defer {
		srv.destroy()
	}
	mut probe := OverloadProbe{
		srv: &srv
	}
	srv.handle(.get, '/busy', overload_probe_handler, voidptr(&probe))!
	mut root := bctx.background()
	mut req := new_request(.get, '/busy', limits)!
	defer {
		req.destroy()
	}
	mut resp := srv.dispatch(mut root, &req)!
	defer {
		resp.destroy()
	}
	assert resp.status_code == 200
	assert probe.saw_overload
	assert probe.overload_code == err_server_overloaded
}

struct ConcurrentHttpState {
mut:
	mtx   &sync.Mutex = unsafe { nil }
	calls int
}

fn concurrent_http_handler(mut ctx bctx.Context, req &Request, user_data voidptr) !Response {
	_ = ctx
	_ = req
	mut st := unsafe { &ConcurrentHttpState(user_data) }
	st.mtx.lock()
	st.calls++
	st.mtx.unlock()
	return new_response(200, []Header{}, []u8{}, make_http_limits())
}

fn concurrent_http_round_trip(self voidptr, mut ctx bctx.Context, req &Request, tls &wire.TlsPolicy, limits HttpLimits) !Response {
	_ = ctx
	_ = req
	_ = tls
	mut st := unsafe { &ConcurrentHttpState(self) }
	st.mtx.lock()
	st.calls++
	st.mtx.unlock()
	return new_response(200, []Header{}, []u8{}, limits)
}

fn concurrent_http_mw(mut ctx bctx.Context, mut req Request, user_data voidptr) ! {
	_ = ctx
	_ = user_data
	req.with_header('X-Concurrent', '1')!
}

fn concurrent_http_mw2(mut ctx bctx.Context, mut req Request, user_data voidptr) ! {
	_ = ctx
	_ = user_data
	req.with_header('X-Concurrent-2', '2')!
}

struct ConcurrentHttpWorkerArgs {
mut:
	srv    &Server = unsafe { nil }
	client &Client = unsafe { nil }
	iters  int
	ok     bool
}

fn concurrent_http_worker(args &ConcurrentHttpWorkerArgs) {
	mut a := unsafe { args }
	limits := make_http_limits()
	mut root := bctx.background()
	mut req := new_request(.get, 'https://api.acme.test/ping', limits) or {
		errors.destroy_error(err)
		return
	}
	defer {
		req.destroy()
	}
	for i := 0; i < a.iters; i++ {
		_ = a.srv.in_flight()
		_ = a.srv.is_shutting_down()
		mut sresp := a.srv.dispatch(mut root, &req) or {
			errors.destroy_error(err)
			return
		}
		sresp.destroy()
		mut cresp := a.client.send(mut root, &req) or {
			errors.destroy_error(err)
			return
		}
		cresp.destroy()
	}
	a.ok = true
}

fn test_http_server_and_client_concurrent_tsan() ! {
	mut mc, clk := make_http_clock()!
	defer {
		mc.destroy()
	}
	limits := make_http_limits()
	mut h_mtx := &sync.Mutex{}
	h_mtx.init()
	mut h_st := &ConcurrentHttpState{
		mtx: h_mtx
	}
	defer {
		h_mtx.destroy()
		unsafe {
			free(h_mtx)
			free(h_st)
		}
	}
	mut srv := &Server{}
	srv_val := new_server(ServerConfig{
		max_concurrent_requests: 8
		max_routes:              8
		limits:                  limits
		shutdown_grace_ns:       1_000_000
		clock:                   clk
	}) or {
		unsafe { free(srv) }
		return err
	}
	unsafe {
		*srv = srv_val
	}
	defer {
		srv.destroy()
		unsafe { free(srv) }
	}
	srv.handle(.get, '/ping', concurrent_http_handler, voidptr(h_st))!

	mut t_mtx := &sync.Mutex{}
	t_mtx.init()
	mut t_st := &ConcurrentHttpState{
		mtx: t_mtx
	}
	defer {
		t_mtx.destroy()
		unsafe {
			free(t_mtx)
			free(t_st)
		}
	}
	tr := HttpTransportRef{
		self:          voidptr(t_st)
		round_trip_fn: concurrent_http_round_trip
		supports_tls:  true
		name:          'conc-http'
	}
	mut client := &Client{}
	client_val := new_client(ClientConfig{
		limits:          limits
		tls:             wire.TlsPolicy{
			mode:            .verify_strict
			min_version:     .tls_1_3
			verify_hostname: true
			trust_store_id:  'roots'
		}
		redirect_policy: .forbid
		retry_mode:      .disabled
		plaintext:       .forbid_plaintext
		max_middlewares: 4
		clock:           clk
	}, tr) or {
		unsafe { free(client) }
		return err
	}
	unsafe {
		*client = client_val
	}
	defer {
		client.destroy()
		unsafe { free(client) }
	}
	client.use_middleware(concurrent_http_mw, unsafe { nil })!

	mut w0 := &ConcurrentHttpWorkerArgs{
		srv:    srv
		client: client
		iters:  24
	}
	mut w1 := &ConcurrentHttpWorkerArgs{
		srv:    srv
		client: client
		iters:  24
	}
	mut w2 := &ConcurrentHttpWorkerArgs{
		srv:    srv
		client: client
		iters:  24
	}
	defer {
		unsafe {
			free(w0)
			free(w1)
			free(w2)
		}
	}
	t0 := spawn concurrent_http_worker(w0)
	t1 := spawn concurrent_http_worker(w1)
	t2 := spawn concurrent_http_worker(w2)
	// Concurrently mutate Server.routes and Client.middlewares while dispatch/send workers run.
	mut reg_ok := true
	extra_paths := ['/extra1', '/extra2', '/extra3']
	for p in extra_paths {
		srv.handle(.get, p, concurrent_http_handler, voidptr(h_st)) or {
			errors.destroy_error(err)
			reg_ok = false
		}
	}
	unsafe { (&array(&extra_paths)).free() }
	client.use_middleware(concurrent_http_mw2, unsafe { nil }) or {
		errors.destroy_error(err)
		reg_ok = false
	}
	t0.wait()
	t1.wait()
	t2.wait()

	assert reg_ok
	assert w0.ok && w1.ok && w2.ok
	assert srv.in_flight() == 0
	h_mtx.lock()
	srv_calls := h_st.calls
	h_mtx.unlock()
	t_mtx.lock()
	cli_calls := t_st.calls
	t_mtx.unlock()
	assert srv_calls == 72
	assert cli_calls == 72
}

struct TlsInspectTransport {
mut:
	saw_trust_match bool
	saw_te          bool
	saw_ce          bool
	saw_trailer     bool
	saw_method      Method
	saw_body_len    int
	hop             int
	mode            int // 0=303 rewrite, 1=GET 200 empty body with CL=5, 2=GET 200 2B body with CL=5, 3=HEAD 200 empty body with CL=max_u64, 4=GET 304 empty body with CL=5, 5=GET 200 streaming CL > max_body_bytes
}

fn tls_inspect_round_trip(self voidptr, mut ctx bctx.Context, req &Request, tls &wire.TlsPolicy, limits HttpLimits) !Response {
	_ = ctx
	mut st := unsafe { &TlsInspectTransport(self) }
	st.hop++
	st.saw_trust_match = tls.trust_store_id == 'root-ca-http-owned'
	if st.mode == 1 {
		mut hdrs := []Header{cap: 1}
		unsafe { hdrs.flags.set(.noslices) }
		hdrs << Header{
			name:  'Content-Length'
			value: '5'
		}
		defer {
			unsafe { hdrs.free() }
		}
		return new_response(200, hdrs, []u8{}, limits)
	}
	if st.mode == 2 {
		// In-module forged Response bypassing new_response to exercise validate_and_cap_response directly.
		mut hdrs := []Header{cap: 1}
		unsafe { hdrs.flags.set(.noslices) }
		hdrs << Header{
			name:  'Content-Length'.clone()
			value: '5'.clone()
			owned: true
		}
		return Response{
			status_code:    200
			headers:        hdrs
			body:           'ab'.bytes()
			max_body_bytes: limits.max_body_bytes
			initialized:    true
		}
	}
	if st.mode == 3 {
		mut hdrs := []Header{cap: 1}
		unsafe { hdrs.flags.set(.noslices) }
		hdrs << Header{
			name:  'Content-Length'
			value: '18446744073709551615'
		}
		defer {
			unsafe { hdrs.free() }
		}
		return new_response(200, hdrs, []u8{}, limits)
	}
	if st.mode == 4 {
		mut hdrs := []Header{cap: 1}
		unsafe { hdrs.flags.set(.noslices) }
		hdrs << Header{
			name:  'Content-Length'
			value: '5'
		}
		defer {
			unsafe { hdrs.free() }
		}
		return new_response(304, hdrs, []u8{}, limits)
	}
	if st.mode == 5 {
		mut hdrs := []Header{cap: 1}
		unsafe { hdrs.flags.set(.noslices) }
		hdrs << Header{
			name:  'Content-Length'
			value: '500'
		}
		defer {
			unsafe { hdrs.free() }
		}
		return new_streaming_response(200, hdrs, BodyReaderRef{
			read_fn: noop_body_read
		}, limits)
	}
	if st.mode == 6 {
		mut hdrs := []Header{cap: 1}
		unsafe { hdrs.flags.set(.noslices) }
		hdrs << Header{
			name:  'Content-Length'
			value: '500'
		}
		defer {
			unsafe { hdrs.free() }
		}
		return new_streaming_response(304, hdrs, BodyReaderRef{
			read_fn: noop_body_read
		}, limits)
	}
	if st.hop == 1 && req.method == .post {
		mut hdrs := []Header{cap: 1}
		unsafe { hdrs.flags.set(.noslices) }
		hdrs << Header{
			name:  'Location'
			value: 'https://api.acme.test/after-303'
		}
		defer {
			unsafe { hdrs.free() }
		}
		return new_response(303, hdrs, []u8{}, limits)
	}
	st.saw_method = req.method
	st.saw_body_len = req.body_bytes().len
	st.saw_te = req.header_value('Transfer-Encoding') != none
	st.saw_ce = req.header_value('Content-Encoding') != none
	st.saw_trailer = req.header_value('Trailer') != none
	return new_response(200, []Header{}, []u8{}, limits)
}

fn noop_body_read(self voidptr, mut ctx bctx.Context, mut dst []u8) !(int, bool) {
	_ = self
	_ = ctx
	_ = dst
	return 0, true
}

struct ClStreamMock {
mut:
	chunks [][]u8
	pos    int
}

fn cl_stream_read(self voidptr, mut ctx bctx.Context, mut dst []u8) !(int, bool) {
	ctx.check()!
	mut st := unsafe { &ClStreamMock(self) }
	if st.pos >= st.chunks.len {
		return 0, true
	}
	chunk := st.chunks[st.pos]
	st.pos++
	n := if chunk.len < dst.len { chunk.len } else { dst.len }
	if n > 0 {
		unsafe { vmemcpy(dst.data, chunk.data, n) }
	}
	return n, st.pos >= st.chunks.len
}

fn cl_mismatch_server_handler(mut ctx bctx.Context, req &Request, user_data voidptr) !Response {
	_ = ctx
	_ = req
	_ = user_data
	mut hdrs := []Header{cap: 1}
	unsafe { hdrs.flags.set(.noslices) }
	hdrs << Header{
		name:  'Content-Length'
		value: '5'
	}
	defer {
		unsafe { hdrs.free() }
	}
	return new_response(200, hdrs, []u8{}, make_http_limits())
}

fn test_http_client_clones_tls_trust_store_and_response_cl_and_303_te_hardening() ! {
	mut mc, clk := make_http_clock()!
	defer {
		mc.destroy()
	}
	limits := make_http_limits()

	// 1. Dynamic trust_store_id and transport.name freed immediately after new_client must not UAF
	//    and retain independent owned storage; 303 rewrite strips body & representation headers.
	mut dyn_trust := 'root-ca-http-owned'.clone()
	mut dyn_name := 'dyn-http-transport'.clone()
	mut tr_st := TlsInspectTransport{}
	mut client := new_client(ClientConfig{
		limits:          limits
		tls:             wire.TlsPolicy{
			mode:            .verify_strict
			min_version:     .tls_1_3
			verify_hostname: true
			trust_store_id:  dyn_trust
		}
		redirect_policy: .follow_same_origin
		retry_mode:      .disabled
		plaintext:       .forbid_plaintext
		max_middlewares: 0
		clock:           clk
	}, HttpTransportRef{
		self:          &tr_st
		round_trip_fn: tls_inspect_round_trip
		supports_tls:  true
		name:          dyn_name
	})!
	unsafe {
		dyn_trust.free()
		dyn_name.free()
	}
	defer {
		client.destroy()
	}
	assert client.cfg.tls.trust_store_id == 'root-ca-http-owned'
	assert client.transport.name == 'dyn-http-transport'

	mut root := bctx.background()
	mut post_req := new_request(.post, 'https://api.acme.test/start', limits)!
	defer {
		post_req.destroy()
	}
	mut body := 'payload'.bytes()
	defer {
		unsafe { body.free() }
	}
	post_req.set_body(body)!
	post_req.with_header('Transfer-Encoding', 'chunked')!
	post_req.with_header('Content-Encoding', 'gzip')!
	post_req.with_header('Trailer', 'X-Checksum')!

	mut resp := client.send(mut root, &post_req)!
	resp.destroy()
	assert tr_st.hop == 2
	assert tr_st.saw_trust_match
	assert tr_st.saw_method == .get
	assert tr_st.saw_body_len == 0
	assert !tr_st.saw_te && !tr_st.saw_ce && !tr_st.saw_trailer

	// 2. Malformed / comma-smuggled / overflowing Content-Length rejected in new_response & new_streaming_response.
	//    Exact u64 max (18446744073709551615) is valid on HEAD; max+1 (18446744073709551616) rejected.
	bad_cls := ['', 'abc', '5, 10', '+5', ' 5', '18446744073709551616']
	defer {
		unsafe { (&array(&bad_cls)).free() }
	}
	for bad_cl in bad_cls {
		mut hdrs := []Header{cap: 1}
		unsafe { hdrs.flags.set(.noslices) }
		hdrs << Header{
			name:  'Content-Length'
			value: bad_cl
		}
		if mut r_bad := new_response(200, hdrs, []u8{}, limits) {
			r_bad.destroy()
			unsafe { hdrs.free() }
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_header
			errors.destroy_error(err)
		}
		if mut rs_bad := new_streaming_response(200, hdrs, BodyReaderRef{
			read_fn: noop_body_read
		}, limits)
		{
			rs_bad.destroy()
			unsafe { hdrs.free() }
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_header
			errors.destroy_error(err)
		}
		unsafe { hdrs.free() }
	}

	// 3. Exact CL match accepted; non-empty body mismatch rejected in new_response;
	//    method/status-aware Client.send & Server.dispatch enforce CL on GET 200 (even with empty body)
	//    while preserving HEAD 200 and GET 304 bodyless semantics.
	mut cl5 := []Header{cap: 1}
	unsafe { cl5.flags.set(.noslices) }
	cl5 << Header{
		name:  'Content-Length'
		value: '5'
	}
	defer {
		unsafe { cl5.free() }
	}
	mut exact_body := 'hello'.bytes()
	defer {
		unsafe { exact_body.free() }
	}
	mut ok_exact := new_response(200, cl5, exact_body, limits)!
	ok_exact.destroy()
	mut mismatch_body := 'ab'.bytes()
	defer {
		unsafe { mismatch_body.free() }
	}
	if mut r_mis := new_response(200, cl5, mismatch_body, limits) {
		r_mis.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_header
		errors.destroy_error(err)
	}

	mut get_req := new_request(.get, 'https://api.acme.test/item', limits)!
	defer {
		get_req.destroy()
	}
	// GET 200 with Content-Length: 5 and empty body rejected on Client.send.
	tr_st.mode = 1
	if mut r_trunc := client.send(mut root, &get_req) {
		r_trunc.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_header
		errors.destroy_error(err)
	}
	// Forged Response bypassing new_response with 2B body and Content-Length: 5 rejected by validate_and_cap_response.
	tr_st.mode = 2
	if mut r_forged := client.send(mut root, &get_req) {
		r_forged.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_header
		errors.destroy_error(err)
	}
	// HEAD 200 with Content-Length: max_u64 and empty body succeeds (preserves HEAD metadata + exact u64 max boundary).
	mut head_req := new_request(.head, 'https://api.acme.test/item', limits)!
	defer {
		head_req.destroy()
	}
	tr_st.mode = 3
	mut r_head := client.send(mut root, &head_req)!
	r_head.destroy()
	// GET 304 Not Modified with Content-Length: 5 and empty body succeeds.
	tr_st.mode = 4
	mut r_304 := client.send(mut root, &get_req)!
	r_304.destroy()
	// GET 200 streaming response declaring Content-Length > max_body_bytes rejected at admission.
	tr_st.mode = 5
	if mut r_big_stream := client.send(mut root, &get_req) {
		r_big_stream.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	// Streaming HEAD 200 and GET 304 carrying Content-Length metadata (even > max_body_bytes)
	// preserve the header and succeed on immediate EOF with 0 transferred bytes and dst untouched.
	mut dst_bodyless := []u8{len: 8, init: u8(0x5a)}
	defer {
		unsafe { dst_bodyless.free() }
	}
	tr_st.mode = 5
	mut r_head_stream := client.send(mut root, &head_req)!
	defer {
		r_head_stream.destroy()
	}
	assert (r_head_stream.header_value('Content-Length') or { '' }) == '500'
	n_hs, eof_hs := r_head_stream.read_body_into(mut root, mut dst_bodyless)!
	assert n_hs == 0 && eof_hs && r_head_stream.body_bytes_read() == 0
	for b in dst_bodyless {
		assert b == u8(0x5a)
	}
	tr_st.mode = 6
	mut r_304_stream := client.send(mut root, &get_req)!
	defer {
		r_304_stream.destroy()
	}
	assert (r_304_stream.header_value('Content-Length') or { '' }) == '500'
	n_304s, eof_304s := r_304_stream.read_body_into(mut root, mut dst_bodyless)!
	assert n_304s == 0 && eof_304s && r_304_stream.body_bytes_read() == 0
	for b in dst_bodyless {
		assert b == u8(0x5a)
	}
	// A bodyless streaming 304 response emitting non-zero body bytes must fail closed leaving dst untouched.
	mut cl_500 := []Header{cap: 1}
	unsafe { cl_500.flags.set(.noslices) }
	cl_500 << Header{
		name:  'Content-Length'
		value: '500'
	}
	defer {
		unsafe { cl_500.free() }
	}
	mut bad_304_chunk := 'x'.bytes()
	mut bad_304_chunks := [bad_304_chunk]
	defer {
		unsafe {
			bad_304_chunk.free()
			(&array(&bad_304_chunks)).free()
		}
	}
	mut sm_bad_304 := ClStreamMock{
		chunks: bad_304_chunks
	}
	mut sr_bad_304 := new_streaming_response(304, cl_500, BodyReaderRef{
		self:    &sm_bad_304
		read_fn: cl_stream_read
	}, limits)!
	defer {
		sr_bad_304.destroy()
	}
	if _, _ := sr_bad_304.read_body_into(mut root, mut dst_bodyless) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_header
		errors.destroy_error(err)
	}
	assert sr_bad_304.body_bytes_read() == 0
	for b in dst_bodyless {
		assert b == u8(0x5a)
	}

	// 4. Streaming read_body_into enforces exact Content-Length atomically (exact ok; truncated & excess leave dst untouched).
	mut c_exact := '12345'.bytes()
	mut chunks_ok := [c_exact]
	defer {
		unsafe {
			c_exact.free()
			(&array(&chunks_ok)).free()
		}
	}
	mut sm_ok := ClStreamMock{
		chunks: chunks_ok
	}
	mut sr_ok := new_streaming_response(200, cl5, BodyReaderRef{
		self:    &sm_ok
		read_fn: cl_stream_read
	}, limits)!
	defer {
		sr_ok.destroy()
	}
	mut dst_ok := []u8{len: 8, init: u8(0x5a)}
	defer {
		unsafe { dst_ok.free() }
	}
	n_ok, eof_ok := sr_ok.read_body_into(mut root, mut dst_ok)!
	assert n_ok == 5 && eof_ok && sr_ok.body_bytes_read() == 5

	mut c_short := '123'.bytes()
	mut chunks_short := [c_short]
	defer {
		unsafe {
			c_short.free()
			(&array(&chunks_short)).free()
		}
	}
	mut sm_short := ClStreamMock{
		chunks: chunks_short
	}
	mut sr_short := new_streaming_response(200, cl5, BodyReaderRef{
		self:    &sm_short
		read_fn: cl_stream_read
	}, limits)!
	defer {
		sr_short.destroy()
	}
	mut dst_short := []u8{len: 8, init: u8(0x5a)}
	defer {
		unsafe { dst_short.free() }
	}
	if _, _ := sr_short.read_body_into(mut root, mut dst_short) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_header
		errors.destroy_error(err)
	}
	assert sr_short.body_bytes_read() == 0
	for b in dst_short {
		assert b == u8(0x5a)
	}

	mut c_over := '123456'.bytes()
	mut chunks_over := [c_over]
	defer {
		unsafe {
			c_over.free()
			(&array(&chunks_over)).free()
		}
	}
	mut sm_over := ClStreamMock{
		chunks: chunks_over
	}
	mut sr_over := new_streaming_response(200, cl5, BodyReaderRef{
		self:    &sm_over
		read_fn: cl_stream_read
	}, limits)!
	defer {
		sr_over.destroy()
	}
	mut dst_over := []u8{len: 8, init: u8(0x5a)}
	defer {
		unsafe { dst_over.free() }
	}
	if _, _ := sr_over.read_body_into(mut root, mut dst_over) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_header
		errors.destroy_error(err)
	}
	assert sr_over.body_bytes_read() == 0
	for b in dst_over {
		assert b == u8(0x5a)
	}

	// 5. Server.dispatch enforces method-aware Content-Length (GET 200 empty body + CL=5 rejected, HEAD 200 accepted)
	//    and nil Request pointer fails closed on Client.send and Server.dispatch.
	if mut r_nil := client.send(mut root, unsafe { nil }) {
		r_nil.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
	mut srv := new_server(ServerConfig{
		max_concurrent_requests: 2
		max_routes:              4
		limits:                  limits
		shutdown_grace_ns:       1_000_000
		clock:                   clk
	})!
	defer {
		srv.destroy()
	}
	srv.handle(.get, '/cl-check', cl_mismatch_server_handler, unsafe { nil })!
	srv.handle(.head, '/cl-check', cl_mismatch_server_handler, unsafe { nil })!
	mut srv_get := new_request(.get, '/cl-check', limits)!
	defer {
		srv_get.destroy()
	}
	if mut bad_sg := srv.dispatch(mut root, &srv_get) {
		bad_sg.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_header
		errors.destroy_error(err)
	}
	mut srv_head := new_request(.head, '/cl-check', limits)!
	defer {
		srv_head.destroy()
	}
	mut ok_sh := srv.dispatch(mut root, &srv_head)!
	ok_sh.destroy()
	if mut s_nil := srv.dispatch(mut root, unsafe { nil }) {
		s_nil.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_uninitialized
		errors.destroy_error(err)
	}
}
