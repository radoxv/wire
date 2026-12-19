module main

import base.clock
import base.context as bctx
import base.errors
import drift_v
import observe
import tasks.resilience
import time
import wire
import wire.http
import x.json2

struct DriftHttpMock {
mut:
	calls         int
	status_seq    []u16
	redirect_locs []string
	error_on_call int
	error_code    int
}

fn drift_http_round_trip(self voidptr, mut ctx bctx.Context, req &http.Request, tls &wire.TlsPolicy, limits http.HttpLimits) !http.Response {
	_ = ctx
	_ = req
	_ = tls
	mut st := unsafe { &DriftHttpMock(self) }
	idx := st.calls
	st.calls++
	if st.calls == st.error_on_call {
		return errors.new_literal(st.error_code, .unavailable, 'mock tls error')
	}
	status := if idx < st.status_seq.len { st.status_seq[idx] } else { u16(200) }
	if idx < st.redirect_locs.len && st.redirect_locs[idx] != '' {
		mut hdrs := []http.Header{cap: 1}
		unsafe { hdrs.flags.set(.noslices) }
		hdrs << http.Header{
			name:  'Location'
			value: st.redirect_locs[idx]
		}
		defer {
			unsafe { hdrs.free() }
		}
		return http.new_response(status, hdrs, []u8{}, limits)
	}
	return http.new_response(status, []http.Header{}, []u8{}, limits)
}

struct DriftStreamMock {
mut:
	chunks [][]u8
	pos    int
}

fn drift_stream_read(self voidptr, mut ctx bctx.Context, mut dst []u8) !(int, bool) {
	ctx.check()!
	mut st := unsafe { &DriftStreamMock(self) }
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

fn drift_ping_handler(mut ctx bctx.Context, req &http.Request, user_data voidptr) !http.Response {
	_ = ctx
	_ = req
	_ = user_data
	return http.new_response(200, []http.Header{}, []u8{}, http.HttpLimits{
		max_headers:      8
		max_header_bytes: 512
		max_body_bytes:   256
		max_uri_bytes:    256
		max_redirects:    2
	})
}

fn run_http_case(mut ctx drift_v.DriftContext, case_id string) ! {
	op := ctx.when_str(case_id, 'operation')!
	mut ok := true
	mut err_code := ''
	mut category := ''
	mut int_out := i64(0)
	mut int_sec := i64(0)
	mut bool_out := false
	observed_writes := []string{}

	limits := http.HttpLimits{
		max_headers:      8
		max_header_bytes: 512
		max_body_bytes:   256
		max_uri_bytes:    256
		max_redirects:    2
	}
	tls := wire.TlsPolicy{
		mode:            .verify_strict
		min_version:     .tls_1_3
		verify_hostname: true
		trust_store_id:  'roots'
	}

	match op {
		'http_header_crlf_rejected' {
			name := ctx.when_str(case_id, 'text_arg')!
			val := ctx.when_str(case_id, 'text_secondary')!
			mut req := http.new_request(.get, 'https://api.acme.test/ping', limits)!
			defer {
				req.destroy()
			}
			if _ := req.with_header(name, val) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(req.headers_count())
		}
		'http_header_smuggling_rejected' {
			mut req := http.new_request(.post, 'https://api.acme.test/upload', limits)!
			defer {
				req.destroy()
			}
			req.with_header('Content-Length', '5')!
			if _ := req.with_header('Transfer-Encoding', 'chunked') {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(req.headers_count())
		}
		'http_redirect_downgrade_rejected' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1000)!
			defer {
				mc.destroy()
			}
			clk := observe.manual_clock_ref(mc)!
			mut st := DriftHttpMock{
				status_seq:    [u16(302)]
				redirect_locs: ['http://api.acme.test/plain']
			}
			defer {
				unsafe {
					st.status_seq.free()
					(&array(&st.redirect_locs)).free()
				}
			}
			mut cli := http.new_client(http.ClientConfig{
				limits:          limits
				tls:             tls
				redirect_policy: .follow_explicit_limit
				retry_mode:      .disabled
				plaintext:       .allow_plaintext
				max_middlewares: 0
				clock:           clk
			}, http.HttpTransportRef{
				self:          &st
				round_trip_fn: drift_http_round_trip
				supports_tls:  true
				name:          'drift-http'
			})!
			defer {
				cli.destroy()
			}
			mut root := bctx.background()
			if mut r := cli.get(mut root, 'https://api.acme.test/start') {
				r.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'http_redirect_limit_exceeded' {
			lim := int(ctx.when_int(case_id, 'int_limit')!)
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1000)!
			defer {
				mc.destroy()
			}
			clk := observe.manual_clock_ref(mc)!
			lim_cfg := http.HttpLimits{
				max_headers:      8
				max_header_bytes: 512
				max_body_bytes:   256
				max_uri_bytes:    256
				max_redirects:    lim
			}
			mut st := DriftHttpMock{
				status_seq:    [u16(302), 302, 302]
				redirect_locs: [
					'https://api.acme.test/r1',
					'https://api.acme.test/r2',
					'https://api.acme.test/r3',
				]
			}
			defer {
				unsafe {
					st.status_seq.free()
					(&array(&st.redirect_locs)).free()
				}
			}
			mut cli := http.new_client(http.ClientConfig{
				limits:          lim_cfg
				tls:             tls
				redirect_policy: .follow_same_origin
				retry_mode:      .disabled
				plaintext:       .forbid_plaintext
				max_middlewares: 0
				clock:           clk
			}, http.HttpTransportRef{
				self:          &st
				round_trip_fn: drift_http_round_trip
				supports_tls:  true
				name:          'drift-http'
			})!
			defer {
				cli.destroy()
			}
			mut root := bctx.background()
			if mut r := cli.get(mut root, 'https://api.acme.test/r0') {
				r.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'http_get_terminal_tls', 'http_post_terminal_tls', 'http_disabled_retry_terminal_tls',
		'http_redirect_terminal_tls' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1000)!
			defer {
				mc.destroy()
			}
			clk := observe.manual_clock_ref(mc)!
			redirect := op == 'http_redirect_terminal_tls'
			post := op == 'http_post_terminal_tls'
			mut st := DriftHttpMock{
				error_code:    int(ctx.when_int(case_id, 'int_input')!)
				error_on_call: if redirect { 2 } else { 1 }
				status_seq:    [u16(302)]
				redirect_locs: ['https://api.acme.test/final']
			}
			defer {
				unsafe {
					st.status_seq.free()
					(&array(&st.redirect_locs)).free()
				}
			}
			retry_mode := if op == 'http_disabled_retry_terminal_tls' {
				http.RetryMode.disabled
			} else if post {
				http.RetryMode.deduplicated_key
			} else {
				http.RetryMode.idempotent_only
			}
			mut cli := http.new_client(http.ClientConfig{
				limits:          limits
				tls:             tls
				redirect_policy: .follow_same_origin
				retry_mode:      retry_mode
				retry_policy:    resilience.RetryPolicy{
					max_attempts:  3
					base_delay_ns: 100
					max_delay_ns:  1000
					backoff:       .exponential
					jitter:        .none
					idempotency:   if post { .deduplicated_key } else { .idempotent_only }
					seed:          1
					clock:         clk.mono_source()
					poll_step:     time.millisecond
				}
				plaintext:       .forbid_plaintext
				max_middlewares: 0
				clock:           clk
			}, http.HttpTransportRef{
				self:          &st
				round_trip_fn: drift_http_round_trip
				supports_tls:  true
				name:          'drift-http'
			})!
			defer {
				cli.destroy()
			}
			mut root := bctx.background()
			mut req := http.new_request(if post { .post } else { .get },
				'https://api.acme.test/start', limits)!
			defer {
				req.destroy()
			}
			if post && ctx.when_int(case_id, 'int_arg')! == 1 {
				req.with_header('Idempotency-Key', 'submission-1')!
			}
			if mut r := cli.send(mut root, &req) {
				r.destroy()
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(st.calls)
		}
		'http_post_retry_blocked' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1000)!
			defer {
				mc.destroy()
			}
			clk := observe.manual_clock_ref(mc)!
			mut st := DriftHttpMock{
				status_seq: [u16(503), 200]
			}
			defer {
				unsafe { st.status_seq.free() }
			}
			mut cli := http.new_client(http.ClientConfig{
				limits:          limits
				tls:             tls
				redirect_policy: .forbid
				retry_mode:      .idempotent_only
				retry_policy:    resilience.RetryPolicy{
					max_attempts:  3
					base_delay_ns: 100
					max_delay_ns:  1000
					backoff:       .exponential
					jitter:        .none
					idempotency:   .idempotent_only
					seed:          1
					clock:         clk.mono_source()
					poll_step:     time.millisecond
				}
				plaintext:       .forbid_plaintext
				max_middlewares: 0
				clock:           clk
			}, http.HttpTransportRef{
				self:          &st
				round_trip_fn: drift_http_round_trip
				supports_tls:  true
				name:          'drift-http'
			})!
			defer {
				cli.destroy()
			}
			mut root := bctx.background()
			mut req := http.new_request(.post, 'https://api.acme.test/submit', limits)!
			defer {
				req.destroy()
			}
			if mut r := cli.send(mut root, &req) {
				r.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(st.calls)
		}
		'http_get_retry_succeeds' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1000)!
			defer {
				mc.destroy()
			}
			clk := observe.manual_clock_ref(mc)!
			mut st := DriftHttpMock{
				status_seq: [u16(503), 200]
			}
			defer {
				unsafe { st.status_seq.free() }
			}
			mut cli := http.new_client(http.ClientConfig{
				limits:          limits
				tls:             tls
				redirect_policy: .forbid
				retry_mode:      .idempotent_only
				retry_policy:    resilience.RetryPolicy{
					max_attempts:  3
					base_delay_ns: 100
					max_delay_ns:  1000
					backoff:       .exponential
					jitter:        .none
					idempotency:   .idempotent_only
					seed:          1
					clock:         clk.mono_source()
					poll_step:     time.millisecond
				}
				plaintext:       .forbid_plaintext
				max_middlewares: 0
				clock:           clk
			}, http.HttpTransportRef{
				self:          &st
				round_trip_fn: drift_http_round_trip
				supports_tls:  true
				name:          'drift-http'
			})!
			defer {
				cli.destroy()
			}
			mut root := bctx.background()
			mut r := cli.get(mut root, 'https://api.acme.test/ping')!
			int_out = i64(r.status_code)
			int_sec = i64(st.calls)
			r.destroy()
		}
		'http_streaming_body_cap' {
			lim := u64(ctx.when_int(case_id, 'int_limit')!)
			slimits := http.HttpLimits{
				max_headers:      8
				max_header_bytes: 512
				max_body_bytes:   lim
				max_uri_bytes:    256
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
			mut st := DriftStreamMock{
				chunks: [c1, c2]
			}
			defer {
				unsafe { (&array(&st.chunks)).free() }
			}
			mut resp := http.new_streaming_response(200, []http.Header{}, http.BodyReaderRef{
				self:    &st
				read_fn: drift_stream_read
			}, slimits)!
			defer {
				resp.destroy()
			}
			mut root := bctx.background()
			mut dst := []u8{len: 6}
			defer {
				unsafe { dst.free() }
			}
			_, _ = resp.read_body_into(mut root, mut dst)!
			if _, _ := resp.read_body_into(mut root, mut dst) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'http_server_dispatch_and_shutdown' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1000)!
			defer {
				mc.destroy()
			}
			clk := observe.manual_clock_ref(mc)!
			mut srv := http.new_server(http.ServerConfig{
				max_concurrent_requests: 2
				max_routes:              4
				limits:                  limits
				shutdown_grace_ns:       1_000_000
				clock:                   clk
			})!
			defer {
				srv.destroy()
			}
			srv.handle(.get, '/ping', drift_ping_handler, unsafe { nil })!
			mut root := bctx.background()
			mut req := http.new_request(.get, 'https://api.acme.test/ping', limits)!
			defer {
				req.destroy()
			}
			mut r := srv.dispatch(mut root, &req)!
			int_out = i64(r.status_code)
			r.destroy()
			bool_out = http.has_builtin_socket_server()
			srv.shutdown(mut root)!
			if mut r2 := srv.dispatch(mut root, &req) {
				r2.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'http_canceled_context_zero_calls' {
			uri := ctx.when_str(case_id, 'text_arg')!
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1000)!
			defer {
				mc.destroy()
			}
			clk := observe.manual_clock_ref(mc)!
			mut st := DriftHttpMock{}
			mut cli := http.new_client(http.ClientConfig{
				limits:          limits
				tls:             tls
				redirect_policy: .forbid
				retry_mode:      .disabled
				plaintext:       .forbid_plaintext
				max_middlewares: 0
				clock:           clk
			}, http.HttpTransportRef{
				self:          &st
				round_trip_fn: drift_http_round_trip
				supports_tls:  true
				name:          'drift-http'
			})!
			defer {
				cli.destroy()
			}
			mut root := bctx.background()
			mut cctx, mut cfn := bctx.with_cancel(mut root, bctx.ContextOptions{
				max_callbacks: 4
				max_children:  4
			})!
			defer {
				cfn.close()
				cctx.destroy()
			}
			cfn.cancel()
			if mut r := cli.get(mut cctx, uri) {
				r.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(st.calls)
		}
		else {
			return error('unsupported operation: ${op}')
		}
	}

	mut obs_map := map[string]json2.Any{}
	obs_map['ok'] = json2.Any(ok)
	obs_map['error_code'] = json2.Any(err_code)
	obs_map['category'] = json2.Any(category)
	obs_map['int_output'] = json2.Any(int_out)
	obs_map['int_secondary'] = json2.Any(int_sec)
	obs_map['bool_output'] = json2.Any(bool_out)
	obs := json2.Any(obs_map).json_str()
	defer {
		unsafe {
			obs.free()
			if err_code != '' {
				err_code.free()
			}
		}
	}
	ctx.check_projection(case_id, obs)!
	if !ctx.in_mutation {
		payload := json2.decode[json2.Any](obs)!
		ctx.record_observation_with_writes(case_id, payload, observed_writes)
	}
}

fn test_wire_http_contract() ! {
	cases := [
		'header-rejects-crlf-injection-atomic',
		'header-rejects-smuggling-conflict',
		'client-forbids-https-to-http-downgrade',
		'client-enforces-max-redirects',
		'client-blocks-non-idempotent-retry',
		'client-retries-idempotent-get-success',
		'response-streaming-body-enforces-max-bytes',
		'server-dispatch-and-graceful-shutdown',
		'canceled-context-skips-transport',
		'get-does-not-retry-peer-verification-failure',
		'post-without-key-preserves-terminal-tls-error',
		'post-with-key-does-not-retry-terminal-tls-error',
		'retry-disabled-still-preserves-terminal-tls-error',
		'redirect-hop-does-not-retry-terminal-tls-error',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'wire-http'
		test:     'tools.drift.tests.wire_http_drift_test#test_wire_http_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_http_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
