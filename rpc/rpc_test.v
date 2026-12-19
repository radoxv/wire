module rpc

import base.clock
import base.context as bctx
import base.errors
import codec.schema
import observe
import security.identity
import security.primitives
import sync
import time
import wire
import wire.http

struct MockRpcTransport {
mut:
	calls       int
	last_rem_ns u64
	reply_bytes []u8
	fail_call   bool
	call_error  int
}

fn mock_rpc_call(self voidptr, mut ctx bctx.Context, ep &wire.Endpoint, tls &wire.TlsPolicy, spec &MethodSpec, req &CallRequest, rem_ns u64) !CallReply {
	_ = ctx
	_ = ep
	_ = tls
	_ = spec
	_ = req
	mut st := unsafe { &MockRpcTransport(self) }
	st.calls++
	st.last_rem_ns = rem_ns
	if st.fail_call {
		return errors.new_literal(err_provider_failed, .unavailable, 'mock transport error')
	}
	if st.call_error != 0 {
		return errors.new_literal(st.call_error, .conflict, 'mock terminal TLS failure')
	}
	return new_call_reply(.ok, st.reply_bytes, 'ok')
}

struct MockHandlerState {
mut:
	calls int
}

fn mock_rpc_handler(mut ctx bctx.Context, peer &identity.Identity, req &CallRequest, user_data voidptr) !CallReply {
	_ = ctx
	_ = peer
	mut st := unsafe { &MockHandlerState(user_data) }
	st.calls++
	return new_call_reply(.ok, req.payload, 'handled')
}

fn mock_rpc_oversized_handler(mut ctx bctx.Context, peer &identity.Identity, req &CallRequest, user_data voidptr) !CallReply {
	_ = ctx
	_ = peer
	_ = req
	_ = user_data
	mut big := [u8(1), 2, 3, 4, 5, 6, 7, 8]
	defer {
		unsafe { big.free() }
	}
	return new_call_reply(.ok, big, 'too-big')
}

fn make_test_clock() !clock.ManualClock {
	return clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 1000)
}

fn make_test_identity(clk observe.ClockRef) !identity.Identity {
	raw := []u8{len: 32, init: u8(0x42 + index)}
	defer {
		unsafe { raw.free() }
	}
	mut key := &primitives.Key{}
	unsafe {
		*key = primitives.new_key(primitives.KeyConfig{
			key_id:      'kid-rpc-1'
			algorithm:   .hmac_sha256
			usage:       .hmac_auth
			policy_mode: .standard_approved_only
		}, raw)!
	}
	issuers := ['https://idp.acme.test']
	algs := [identity.TokenAlg.hs256]
	mut v := &identity.TokenVerifier{}
	unsafe {
		*v = identity.new_token_verifier(identity.VerifierConfig{
			allowed_issuers:    issuers
			expected_audience:  'api.acme.test'
			allowed_algs:       algs
			max_clock_skew_sec: 10
			max_token_bytes:    4096
			require_nonce:      true
			require_jti:        true
			clock:              clk
		}) or {
			(&array(&issuers)).free()
			(&array(&algs)).free()
			key.destroy()
			free(key)
			free(v)
			return err
		}
		(&array(&issuers)).free()
		(&array(&algs)).free()
	}
	roles := ['rpc_caller']
	tok := identity.sign_hs256_token(identity.ClaimsInput{
		key_id:   'kid-rpc-1'
		sub:      'svc-a'
		iss:      'https://idp.acme.test'
		aud:      'api.acme.test'
		tenant:   'acme'
		jti:      'jti-rpc-1'
		nonce:    'n-rpc-1'
		exp_unix: 1700000100
		has_nbf:  true
		nbf_unix: 1699999990
		has_iat:  true
		iat_unix: 1700000000
		roles:    roles
	}, key, 4096) or {
		unsafe { (&array(&roles)).free() }
		v.destroy()
		key.destroy()
		unsafe {
			free(v)
			free(key)
		}
		return err
	}
	unsafe { (&array(&roles)).free() }
	mut claims := &identity.Claims{}
	unsafe {
		*claims = v.verify_hs256(tok, 'https://idp.acme.test', key, 'n-rpc-1') or {
			tok.free()
			v.destroy()
			key.destroy()
			free(v)
			free(key)
			free(claims)
			return err
		}
		tok.free()
	}
	v.destroy()
	key.destroy()
	unsafe {
		free(v)
		free(key)
	}
	id := claims.to_identity() or {
		claims.destroy()
		unsafe { free(claims) }
		return err
	}
	claims.destroy()
	unsafe { free(claims) }
	return id
}

fn make_test_schema(ver schema.SchemaVersion, fields []schema.FieldSpec) !schema.Schema {
	return schema.new_schema('TestReq', ver, fields, schema.SchemaLimits{
		max_fields:     16
		max_name_bytes: 64
	})
}

fn default_http_limits() http.HttpLimits {
	return http.HttpLimits{
		max_headers:      16
		max_header_bytes: 4096
		max_body_bytes:   65536
		max_uri_bytes:    1024
		max_redirects:    0
	}
}

fn strict_tls() wire.TlsPolicy {
	return wire.TlsPolicy{
		mode:            .verify_strict
		min_version:     .tls_1_3
		verify_hostname: true
		trust_store_id:  'roots'
	}
}

fn test_method_spec_request_reply_lifecycle() ! {
	v1 := schema.SchemaVersion{
		major: 1
		minor: 2
	}
	mut spec := new_method_spec('acme.v1.Echo', 'Ping', v1, true, true, 64, 128)!
	defer {
		spec.destroy()
	}
	fname := spec.full_name()!
	defer {
		unsafe { fname.free() }
	}
	assert fname == '/acme.v1.Echo/Ping'

	// Invalid method ident containing '/'
	if _ := new_method_spec('acme/v1', 'Ping', v1, true, false, 64, 128) {
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_method
		errors.destroy_error(err)
	}

	mut p := [u8(1), 2, 3]
	defer {
		unsafe { p.free() }
	}
	mut req := new_call_request('acme.v1.Echo', 'Ping', schema.SchemaVersion{
		major: 1
		minor: 0
	}, 'idem-1', p)!
	defer {
		req.destroy()
	}
	req.validate(&spec)!

	// Incompatible major version
	mut bad_req := new_call_request('acme.v1.Echo', 'Ping', schema.SchemaVersion{
		major: 2
		minor: 0
	}, '', p)!
	defer {
		bad_req.destroy()
	}
	if _ := bad_req.validate(&spec) {
		assert false
	} else {
		assert errors.code_of(err) == err_schema_incompatible
		errors.destroy_error(err)
	}

	mut rep := new_call_reply(.ok, p, 'done')!
	assert rep.is_ok()
	rep.destroy()
	rep.destroy()
}

fn test_rpc_call_preserves_terminal_tls_errors() ! {
	mut mc := make_test_clock()!
	defer {
		mc.destroy()
	}
	schemes := ['https']
	defer {
		unsafe { (&array(&schemes)).free() }
	}
	mut ep := wire.parse_endpoint('https://rpc.acme.test/v1', schemes, 256)!
	defer {
		ep.destroy()
	}
	mut st := MockRpcTransport{}
	mut client := new_client(ClientConfig{
		binding:         .grpc_http2
		endpoint:        ep
		tls:             strict_tls()
		http_limits:     default_http_limits()
		deadline_policy: .allow_unbounded
		clock:           observe.manual_clock_ref(mc)!
	}, RpcTransportRef{
		self:         &st
		call_fn:      mock_rpc_call
		binding:      .grpc_http2
		supports_tls: true
		name:         'mock-grpc'
	})!
	defer {
		client.destroy()
	}
	v1 := schema.SchemaVersion{ major: 1 }
	mut spec := new_method_spec('acme.v1.Echo', 'Ping', v1, true, false, 64, 64)!
	defer {
		spec.destroy()
	}
	mut req := new_call_request('acme.v1.Echo', 'Ping', v1, '', []u8{})!
	defer {
		req.destroy()
	}
	mut bg := bctx.background()
	codes := [wire.err_peer_verification_failed, wire.err_trust_store_unavailable,
		wire.err_tls_requirement_unsupported, wire.err_egress_denied]!
	for i, code in codes {
		st.call_error = code
		if mut r := client.call(mut bg, &spec, &req) {
			r.destroy()
			assert false
		} else {
			if code == wire.err_egress_denied {
				assert errors.code_of(err) == err_provider_failed
				assert err.msg() == 'rpc transport call failed'
			} else {
				assert errors.code_of(err) == code
				assert err.msg() == 'mock terminal TLS failure'
			}
			errors.destroy_error(err)
		}
		assert st.calls == i + 1
	}
}

fn test_client_deadline_cancellation_and_call() ! {
	mut mc := make_test_clock()!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	schemes := ['https', 'http']
	defer {
		unsafe { (&array(&schemes)).free() }
	}
	mut ep := wire.parse_endpoint('https://rpc.acme.test:443/v1', schemes, 256)!
	defer {
		ep.destroy()
	}

	mut reply_p := [u8(9), 8]
	defer {
		unsafe { reply_p.free() }
	}
	mut tr_state := MockRpcTransport{
		reply_bytes: reply_p
	}
	tr := RpcTransportRef{
		self:         &tr_state
		call_fn:      mock_rpc_call
		binding:      .grpc_http2
		supports_tls: true
		name:         'mock-grpc'
	}

	// Reject binding mismatch
	if mut bad_c := new_client(ClientConfig{
		binding:         .connect_http
		endpoint:        ep
		tls:             strict_tls()
		http_limits:     default_http_limits()
		deadline_policy: .require_deadline
		clock:           clk
	}, tr)
	{
		bad_c.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_invalid_config
		errors.destroy_error(err)
	}

	mut client := new_client(ClientConfig{
		binding:         .grpc_http2
		endpoint:        ep
		tls:             strict_tls()
		http_limits:     default_http_limits()
		deadline_policy: .require_deadline
		clock:           clk
	}, tr)!
	defer {
		client.destroy()
	}

	v1 := schema.SchemaVersion{
		major: 1
		minor: 0
	}
	mut spec := new_method_spec('acme.v1.Echo', 'Ping', v1, true, false, 64, 64)!
	defer {
		spec.destroy()
	}
	mut p := [u8(1), 2]
	defer {
		unsafe { p.free() }
	}
	mut req := new_call_request('acme.v1.Echo', 'Ping', v1, 'k1', p)!
	defer {
		req.destroy()
	}

	// Missing deadline fails closed with zero transport calls
	mut bg := bctx.background()
	if mut r := client.call(mut bg, &spec, &req) {
		r.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_deadline_required
		errors.destroy_error(err)
	}
	assert tr_state.calls == 0

	// Canceled context fails closed with zero transport calls
	mut cctx, mut cancel_fn := bctx.with_cancel(mut bg, bctx.ContextOptions{
		max_callbacks: 4
		max_children:  4
	})!
	defer {
		cancel_fn.close()
		cctx.destroy()
	}
	cancel_fn.cancel()
	if mut r := client.call(mut cctx, &spec, &req) {
		r.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_canceled
		errors.destroy_error(err)
	}
	assert tr_state.calls == 0

	// Valid deadline succeeds and propagates remaining ns
	mut dctx, mut dl_cancel := bctx.with_timeout(mut bg, 500 * time.millisecond, bctx.ContextOptions{
		max_callbacks: 4
		max_children:  4
	})!
	defer {
		dl_cancel.close()
		dctx.destroy()
	}
	mut rep := client.call(mut dctx, &spec, &req)!
	defer {
		rep.destroy()
	}
	assert rep.is_ok()
	assert tr_state.calls == 1
	assert tr_state.last_rem_ns > 0
}

fn test_server_register_auth_schema_and_dispatch() ! {
	mut mc := make_test_clock()!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!

	mut srv := new_server(ServerConfig{
		binding:          .grpc_http2
		max_methods:      2
		compat_direction: .backward
		type_evolution:   .exact_only
		clock:            clk
	})!
	defer {
		srv.destroy()
	}

	v1 := schema.SchemaVersion{
		major: 1
		minor: 0
	}
	f_id := schema.FieldSpec{
		id:          1
		name:        'id'
		kind:        .i64_t
		requirement: .required
		max_bytes:   0
	}
	f_tag := schema.FieldSpec{
		id:          2
		name:        'tag'
		kind:        .string_t
		requirement: .optional
		max_bytes:   32
	}
	f_id_bad := schema.FieldSpec{
		id:          1
		name:        'id'
		kind:        .string_t
		requirement: .required
		max_bytes:   32
	}
	fields_v1 := [f_id]
	fields_v2_ok := [f_id, f_tag]
	fields_v2_bad := [f_id_bad]
	defer {
		unsafe {
			(&array(&fields_v1)).free()
			(&array(&fields_v2_ok)).free()
			(&array(&fields_v2_bad)).free()
		}
	}
	mut s1 := make_test_schema(v1, fields_v1)!
	defer {
		s1.destroy()
	}
	mut s2_ok := make_test_schema(schema.SchemaVersion{ major: 1, minor: 1 }, fields_v2_ok)!
	defer {
		s2_ok.destroy()
	}
	mut s2_bad := make_test_schema(schema.SchemaVersion{ major: 1, minor: 2 }, fields_v2_bad)!
	defer {
		s2_bad.destroy()
	}

	srv.check_schema_evolution(&s2_ok, &s1)!
	if _ := srv.check_schema_evolution(&s2_bad, &s1) {
		assert false
	} else {
		assert errors.code_of(err) == err_schema_incompatible
		errors.destroy_error(err)
	}

	mut hstate := MockHandlerState{}
	mut spec := new_method_spec('acme.v1.Echo', 'AuthPing', v1, true, true, 16, 4)!
	defer {
		spec.destroy()
	}
	srv.register(spec, &s1, mock_rpc_handler, &hstate)!
	assert srv.method_count() == 1

	// Duplicate registration rejected
	if _ := srv.register(spec, &s1, mock_rpc_handler, &hstate) {
		assert false
	} else {
		assert errors.code_of(err) == err_method_conflict
		errors.destroy_error(err)
	}

	// Second method with oversized response cap test
	mut spec2 := new_method_spec('acme.v1.Echo', 'BigResp', v1, true, false, 16, 4)!
	defer {
		spec2.destroy()
	}
	srv.register(spec2, &s1, mock_rpc_oversized_handler, unsafe { nil })!
	assert srv.method_count() == 2

	mut bg := bctx.background()
	mut p := [u8(1), 2]
	defer {
		unsafe { p.free() }
	}
	mut req := new_call_request('acme.v1.Echo', 'AuthPing', v1, '', p)!
	defer {
		req.destroy()
	}

	// Missing auth rejected before handler
	if mut r := srv.dispatch(mut bg, unsafe { nil }, &req) {
		r.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_unauthenticated
		errors.destroy_error(err)
	}
	assert hstate.calls == 0

	// Valid identity succeeds
	mut id := make_test_identity(clk)!
	defer {
		id.destroy()
	}
	mut ok_rep := srv.dispatch(mut bg, &id, &req)!
	defer {
		ok_rep.destroy()
	}
	assert ok_rep.is_ok()
	assert hstate.calls == 1

	// Oversized response from handler rejected
	mut req2 := new_call_request('acme.v1.Echo', 'BigResp', v1, '', p)!
	defer {
		req2.destroy()
	}
	if mut r := srv.dispatch(mut bg, unsafe { nil }, &req2) {
		r.destroy()
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
}

fn destroy_rpc_stream_msg(m_in StreamMessage) {
	mut m := m_in
	m.destroy()
}

fn test_stream_backpressure_and_drain() ! {
	mut st := &Stream{}
	unsafe {
		*st = new_stream(StreamConfig{
			capacity:          2
			max_message_bytes: 4
			backpressure:      .fail_fast
		})!
	}
	defer {
		st.destroy()
		unsafe { free(st) }
	}
	assert st.cap() == 2
	assert st.len() == 0

	mut p := [u8(1), 2, 3]
	mut big := [u8(1), 2, 3, 4, 5]
	defer {
		unsafe {
			p.free()
			big.free()
		}
	}

	// Oversized rejected atomically
	if _ := st.try_send(big) {
		assert false
	} else {
		assert errors.code_of(err) == err_limit_exceeded
		errors.destroy_error(err)
	}
	assert st.len() == 0

	assert st.try_send(p)! == true
	assert st.try_send(p)! == true
	assert st.try_send(p)! == false
	assert st.len() == 2

	mut bg := &bctx.Context{}
	unsafe {
		*bg = bctx.background()
	}
	defer {
		unsafe { free(bg) }
	}
	m1, ok1 := st.receive(mut bg)!
	assert ok1
	assert m1.sequence == 1
	destroy_rpc_stream_msg(m1)

	// Send one more and let destroy() drain it without leaks
	seq := st.send(mut bg, p)!
	assert seq == 4
	assert st.len() == 2
	st.close()
	st.destroy()
	st.destroy()
}

fn stream_worker(st_ptr &Stream, count int) {
	mut st := unsafe { st_ptr }
	mut bg := bctx.background()
	mut payload := 'x'.bytes()
	defer {
		unsafe { payload.free() }
	}
	for i := 0; i < count; i++ {
		_ = st.send(mut bg, payload) or {
			errors.destroy_error(err)
			return
		}
	}
}

fn test_rpc_stream_concurrent_seq_uniqueness() {
	tmp_st := new_stream(StreamConfig{
		capacity:          16
		backpressure:      .block
		max_message_bytes: 64
	})!
	mut st := &Stream{}
	unsafe {
		*st = tmp_st
	}
	defer {
		st.destroy()
		unsafe { free(st) }
	}
	t1 := spawn stream_worker(st, 8)
	t2 := spawn stream_worker(st, 8)
	t1.wait()
	t2.wait()

	mut bg := bctx.background()
	mut seen := []bool{len: 17, init: false}
	defer {
		unsafe { seen.free() }
	}
	for i := 0; i < 16; i++ {
		m, ok := st.receive(mut bg)!
		assert ok
		assert m.sequence >= 1 && m.sequence <= 16
		assert !seen[int(m.sequence)]
		seen[int(m.sequence)] = true
		destroy_rpc_stream_msg(m)
	}
}

struct SyncRpcHandlerState {
mut:
	mtx   &sync.Mutex = unsafe { nil }
	calls int
}

fn sync_rpc_handler(mut ctx bctx.Context, peer &identity.Identity, req &CallRequest, user_data voidptr) !CallReply {
	_ = ctx
	_ = peer
	mut st := unsafe { &SyncRpcHandlerState(user_data) }
	st.mtx.lock()
	st.calls++
	st.mtx.unlock()
	return new_call_reply(.ok, req.payload, 'ok')
}

struct RpcDispatchWorkerArgs {
mut:
	srv   &Server            = unsafe { nil }
	peer  &identity.Identity = unsafe { nil }
	iters int
	ok    bool
}

fn rpc_dispatch_worker(args &RpcDispatchWorkerArgs) {
	mut a := unsafe { args }
	mut bg := bctx.background()
	v1 := schema.SchemaVersion{
		major: 1
		minor: 0
	}
	mut payload := [u8(7), 8, 9]
	defer {
		unsafe { payload.free() }
	}
	mut req := new_call_request('acme.v1.Math', 'Add', v1, '', payload) or {
		errors.destroy_error(err)
		return
	}
	defer {
		req.destroy()
	}
	for i := 0; i < a.iters; i++ {
		_ = a.srv.method_count()
		mut reply := a.srv.dispatch(mut bg, a.peer, &req) or {
			errors.destroy_error(err)
			return
		}
		ok := reply.is_ok()
		reply.destroy()
		if !ok {
			return
		}
	}
	a.ok = true
}

fn test_rpc_server_concurrent_dispatch_tsan() ! {
	mut mc := make_test_clock()!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	mut srv := &Server{}
	srv_val := new_server(ServerConfig{
		binding:          .grpc_http2
		max_methods:      4
		compat_direction: .backward
		type_evolution:   .exact_only
		clock:            clk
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
	v1 := schema.SchemaVersion{
		major: 1
		minor: 0
	}
	fields := [
		schema.FieldSpec{
			id:          1
			name:        'x'
			kind:        .i64_t
			requirement: .required
			max_bytes:   0
		},
	]
	defer {
		unsafe { (&array(&fields)).free() }
	}
	mut req_schema := make_test_schema(v1, fields)!
	defer {
		req_schema.destroy()
	}
	mut spec := new_method_spec('acme.v1.Math', 'Add', v1, true, true, 64, 64)!
	defer {
		spec.destroy()
	}
	mut hmtx := &sync.Mutex{}
	hmtx.init()
	mut hst := &SyncRpcHandlerState{
		mtx: hmtx
	}
	defer {
		hmtx.destroy()
		unsafe {
			free(hmtx)
			free(hst)
		}
	}
	srv.register(spec, &req_schema, sync_rpc_handler, voidptr(hst))!

	mut peer := &identity.Identity{}
	peer_val := make_test_identity(clk) or {
		unsafe { free(peer) }
		return err
	}
	unsafe {
		*peer = peer_val
	}
	defer {
		peer.destroy()
		unsafe { free(peer) }
	}

	mut spec2 := new_method_spec('acme.v1.Math', 'Sub', v1, true, true, 64, 64)!
	defer {
		spec2.destroy()
	}
	mut spec3 := new_method_spec('acme.v1.Math', 'Mul', v1, true, true, 64, 64)!
	defer {
		spec3.destroy()
	}

	mut w0 := &RpcDispatchWorkerArgs{
		srv:   srv
		peer:  peer
		iters: 24
	}
	mut w1 := &RpcDispatchWorkerArgs{
		srv:   srv
		peer:  peer
		iters: 24
	}
	mut w2 := &RpcDispatchWorkerArgs{
		srv:   srv
		peer:  peer
		iters: 24
	}
	defer {
		unsafe {
			free(w0)
			free(w1)
			free(w2)
		}
	}
	t0 := spawn rpc_dispatch_worker(w0)
	t1 := spawn rpc_dispatch_worker(w1)
	t2 := spawn rpc_dispatch_worker(w2)
	// Concurrently register additional methods while dispatch/method_count workers run.
	mut reg_ok := true
	srv.register(spec2, &req_schema, sync_rpc_handler, voidptr(hst)) or {
		errors.destroy_error(err)
		reg_ok = false
	}
	srv.register(spec3, &req_schema, sync_rpc_handler, voidptr(hst)) or {
		errors.destroy_error(err)
		reg_ok = false
	}
	t0.wait()
	t1.wait()
	t2.wait()

	assert reg_ok
	assert w0.ok && w1.ok && w2.ok
	hmtx.lock()
	total := hst.calls
	hmtx.unlock()
	assert total == 72
	assert srv.method_count() == 3
}
