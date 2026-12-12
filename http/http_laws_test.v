module http

import base.clock
import base.context as bctx
import base.errors
import observe
import tasks.resilience
import time
import wire

fn oracle_xorshift64(state u64) u64 {
	mut x := state
	x ^= x << 13
	x ^= x >> 7
	x ^= x << 17
	return x
}

struct LawTransport {
mut:
	calls       int
	target_loc  string
	resp_status u16
}

fn law_round_trip(self voidptr, mut ctx bctx.Context, req &Request, tls &wire.TlsPolicy, limits HttpLimits) !Response {
	_ = ctx
	_ = req
	_ = tls
	mut st := unsafe { &LawTransport(self) }
	st.calls++
	if st.target_loc != '' {
		mut hdrs := []Header{cap: 1}
		unsafe { hdrs.flags.set(.noslices) }
		hdrs << Header{
			name:  'Location'
			value: st.target_loc
		}
		defer {
			unsafe { hdrs.free() }
		}
		return new_response(302, hdrs, []u8{}, limits)
	}
	return new_response(st.resp_status, []Header{}, []u8{}, limits)
}

fn test_law_header_injection_and_smuggling_immunity() {
	limits := HttpLimits{
		max_headers:      16
		max_header_bytes: 1024
		max_body_bytes:   256
		max_uri_bytes:    256
		max_redirects:    2
	}
	mut rng := u64(0x9e3779b97f4a7c15)
	bad_vals := ['v-\x00-end', 'v-\n-end', 'v-\r-end', 'v-\x7f-end']
	defer {
		unsafe { (&array(&bad_vals)).free() }
	}
	for _ in 0 .. 32 {
		rng = oracle_xorshift64(rng)
		val := bad_vals[int(rng % u64(bad_vals.len))]
		mut req := new_request(.get, 'https://api.acme.test/law', limits) or {
			errors.destroy_error(err)
			assert false
			return
		}
		if _ := req.with_header('X-Test', val) {
			req.destroy()
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_header
			errors.destroy_error(err)
		}
		assert req.headers_count() == 0

		// Smuggling check: Content-Length + Transfer-Encoding always rejected
		req.with_header('Content-Length', '4') or {
			errors.destroy_error(err)
			req.destroy()
			assert false
		}
		if _ := req.with_header('Transfer-Encoding', 'chunked') {
			req.destroy()
			assert false
		} else {
			assert errors.code_of(err) == err_invalid_header
			errors.destroy_error(err)
		}
		assert req.headers_count() == 1
		req.destroy()
	}
}

fn make_downgrade_loc(iter int) string {
	return 'http://downgrade-${iter}.acme.test/x'
}

fn test_law_https_downgrade_and_idempotency_guard() {
	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 1000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	limits := HttpLimits{
		max_headers:      16
		max_header_bytes: 1024
		max_body_bytes:   256
		max_uri_bytes:    256
		max_redirects:    3
	}
	tls := wire.TlsPolicy{
		mode:            .verify_strict
		min_version:     .tls_1_3
		verify_hostname: true
		trust_store_id:  'system-roots'
	}
	retry := resilience.RetryPolicy{
		max_attempts:  3
		base_delay_ns: 100
		max_delay_ns:  1000
		backoff:       .exponential
		jitter:        .none
		idempotency:   .idempotent_only
		seed:          99
		clock:         clk.mono_source()
		poll_step:     time.millisecond
	}

	mut rng := u64(0x5555555512345678)
	mut root := bctx.background()
	methods := [Method.get, .head, .post, .put, .patch, .delete, .options]
	defer {
		unsafe { (&array(&methods)).free() }
	}

	for iter in 0 .. 21 {
		rng = oracle_xorshift64(rng)
		// Every https -> http redirect must fail closed regardless of redirect policy
		mut st_dl := LawTransport{
			target_loc: make_downgrade_loc(iter)
		}
		defer {
			unsafe { st_dl.target_loc.free() }
		}
		pol := if (rng & 1) == 0 {
			RedirectPolicy.follow_same_origin
		} else {
			RedirectPolicy.follow_explicit_limit
		}
		mut cli_dl := new_client(ClientConfig{
			limits:          limits
			tls:             tls
			redirect_policy: pol
			retry_mode:      .disabled
			plaintext:       .allow_plaintext
			max_middlewares: 0
			clock:           clk
		}, HttpTransportRef{
			self:          &st_dl
			round_trip_fn: law_round_trip
			supports_tls:  true
			name:          'law-http'
		})!
		if mut bad := cli_dl.get(mut root, 'https://api.acme.test/start') {
			bad.destroy()
			cli_dl.destroy()
			assert false
		} else {
			assert errors.code_of(err) == err_redirect_forbidden
			errors.destroy_error(err)
		}
		cli_dl.destroy()

		// Non-idempotent methods never retry under .idempotent_only
		m := methods[iter % methods.len]
		mut st_rt := LawTransport{
			resp_status: 503
		}
		mut cli_rt := new_client(ClientConfig{
			limits:          limits
			tls:             tls
			redirect_policy: .forbid
			retry_mode:      .idempotent_only
			retry_policy:    retry
			plaintext:       .forbid_plaintext
			max_middlewares: 0
			clock:           clk
		}, HttpTransportRef{
			self:          &st_rt
			round_trip_fn: law_round_trip
			supports_tls:  true
			name:          'law-http'
		})!
		mut req := new_request(m, 'https://api.acme.test/item', limits)!
		if mut r := cli_rt.send(mut root, &req) {
			r.destroy()
			assert m.is_idempotent()
			assert st_rt.calls == retry.max_attempts
		} else {
			assert !m.is_idempotent()
			assert errors.code_of(err) == err_non_idempotent_retry
			assert st_rt.calls == 1
			errors.destroy_error(err)
		}
		req.destroy()
		cli_rt.destroy()
	}
}
