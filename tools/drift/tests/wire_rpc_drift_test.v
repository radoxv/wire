module main

import base.clock
import base.context as bctx
import base.errors
import codec.schema
import drift_v
import observe
import security.identity
import time
import wire
import wire.http
import wire.rpc
import x.json2

struct DriftRpcTransport {
mut:
	calls       int
	last_rem_ns u64
	error_code  int
}

fn drift_rpc_call(self voidptr, mut ctx bctx.Context, ep &wire.Endpoint, tls &wire.TlsPolicy, spec &rpc.MethodSpec, req &rpc.CallRequest, rem_ns u64) !rpc.CallReply {
	_ = ctx
	_ = ep
	_ = tls
	_ = spec
	_ = req
	mut st := unsafe { &DriftRpcTransport(self) }
	st.calls++
	st.last_rem_ns = rem_ns
	if st.error_code != 0 {
		return errors.new_literal(st.error_code, .conflict, 'mock peer verification failure')
	}
	mut p := [u8(1), 2]
	defer {
		unsafe { p.free() }
	}
	return rpc.new_call_reply(.ok, p, 'ok')
}

struct DriftRpcHandlerState {
mut:
	calls int
}

fn drift_rpc_handler(mut ctx bctx.Context, peer &identity.Identity, req &rpc.CallRequest, user_data voidptr) !rpc.CallReply {
	_ = ctx
	_ = peer
	mut st := unsafe { &DriftRpcHandlerState(user_data) }
	st.calls++
	return rpc.new_call_reply(.ok, req.payload, 'ok')
}

fn drift_http_limits() http.HttpLimits {
	return http.HttpLimits{
		max_headers:      8
		max_header_bytes: 1024
		max_body_bytes:   4096
		max_uri_bytes:    512
		max_redirects:    0
	}
}

fn drift_strict_tls() wire.TlsPolicy {
	return wire.TlsPolicy{
		mode:            .verify_strict
		min_version:     .tls_1_3
		verify_hostname: true
		trust_store_id:  'roots'
	}
}

fn drift_make_schema(ver schema.SchemaVersion, fields []schema.FieldSpec) !schema.Schema {
	return schema.new_schema('DriftReq', ver, fields, schema.SchemaLimits{
		max_fields:     8
		max_name_bytes: 32
	})
}

fn run_rpc_case(mut ctx drift_v.DriftContext, case_id string) ! {
	op := ctx.when_str(case_id, 'operation')!
	mut ok := true
	mut err_code := ''
	mut category := ''
	mut int_out := i64(0)
	mut bool_out := false
	mut bool_sec := false
	observed_writes := []string{}

	mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000), .manual)!, 1000)!
	defer {
		mc.destroy()
	}
	clk := observe.manual_clock_ref(mc)!
	schemes := ['https']
	defer {
		unsafe { (&array(&schemes)).free() }
	}

	match op {
		'rpc_missing_deadline_rejected', 'rpc_call_terminal_tls' {
			mut ep := wire.parse_endpoint('https://rpc.acme.test:443/v1', schemes, 256)!
			defer {
				ep.destroy()
			}
			mut tr_st := DriftRpcTransport{}
			terminal := op == 'rpc_call_terminal_tls'
			if terminal {
				tr_st.error_code = int(ctx.when_int(case_id, 'int_input')!)
			}
			tr := rpc.RpcTransportRef{
				self:         &tr_st
				call_fn:      drift_rpc_call
				binding:      .grpc_http2
				supports_tls: true
				name:         'drift-rpc'
			}
			mut client := rpc.new_client(rpc.ClientConfig{
				binding:         .grpc_http2
				endpoint:        ep
				tls:             drift_strict_tls()
				http_limits:     drift_http_limits()
				deadline_policy: if terminal { .allow_unbounded } else { .require_deadline }
				clock:           clk
			}, tr)!
			defer {
				client.destroy()
			}
			v1 := schema.SchemaVersion{
				major: 1
				minor: 0
			}
			mut spec := rpc.new_method_spec('acme.v1.Echo', 'Ping', v1, true, false, 64,
				64)!
			defer {
				spec.destroy()
			}
			mut p := [u8(1)]
			defer {
				unsafe { p.free() }
			}
			mut req := rpc.new_call_request('acme.v1.Echo', 'Ping', v1, '', p)!
			defer {
				req.destroy()
			}
			mut bg := bctx.background()
			if mut r := client.call(mut bg, &spec, &req) {
				r.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(tr_st.calls)
		}
		'rpc_client_call_ok' {
			mut ep := wire.parse_endpoint('https://rpc.acme.test:443/v1', schemes, 256)!
			defer {
				ep.destroy()
			}
			mut tr_st := DriftRpcTransport{}
			tr := rpc.RpcTransportRef{
				self:         &tr_st
				call_fn:      drift_rpc_call
				binding:      .grpc_http2
				supports_tls: true
				name:         'drift-rpc'
			}
			mut client := rpc.new_client(rpc.ClientConfig{
				binding:         .grpc_http2
				endpoint:        ep
				tls:             drift_strict_tls()
				http_limits:     drift_http_limits()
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
			mut spec := rpc.new_method_spec('acme.v1.Echo', 'Ping', v1, true, false, 64,
				64)!
			defer {
				spec.destroy()
			}
			mut p := [u8(1)]
			defer {
				unsafe { p.free() }
			}
			mut req := rpc.new_call_request('acme.v1.Echo', 'Ping', v1, 'k1', p)!
			defer {
				req.destroy()
			}
			mut bg := bctx.background()
			mut dctx, mut dl_cancel := bctx.with_timeout(mut bg, 500 * time.millisecond,
				bctx.ContextOptions{
					max_callbacks: 4
					max_children:  4
				})!
			defer {
				dl_cancel.close()
				dctx.destroy()
			}
			mut rep := client.call(mut dctx, &spec, &req)!
			bool_out = rep.is_ok()
			bool_sec = tr_st.last_rem_ns > 0
			rep.destroy()
		}
		'rpc_server_unauthenticated' {
			mut srv := rpc.new_server(rpc.ServerConfig{
				binding:          .grpc_http2
				max_methods:      4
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
			f1 := schema.FieldSpec{
				id:          1
				name:        'id'
				kind:        .i64_t
				requirement: .required
			}
			arr1 := [f1]
			defer {
				unsafe { (&array(&arr1)).free() }
			}
			mut s1 := drift_make_schema(v1, arr1)!
			defer {
				s1.destroy()
			}
			mut hstate := DriftRpcHandlerState{}
			mut spec := rpc.new_method_spec('acme.v1.Echo', 'Auth', v1, true, true, 64,
				64)!
			defer {
				spec.destroy()
			}
			srv.register(spec, &s1, drift_rpc_handler, &hstate)!
			mut p := [u8(1)]
			defer {
				unsafe { p.free() }
			}
			mut req := rpc.new_call_request('acme.v1.Echo', 'Auth', v1, '', p)!
			defer {
				req.destroy()
			}
			mut bg := bctx.background()
			if mut r := srv.dispatch(mut bg, unsafe { nil }, &req) {
				r.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(hstate.calls)
		}
		'rpc_server_schema_major_mismatch' {
			mut srv := rpc.new_server(rpc.ServerConfig{
				binding:          .grpc_http2
				max_methods:      4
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
			f1 := schema.FieldSpec{
				id:          1
				name:        'id'
				kind:        .i64_t
				requirement: .required
			}
			arr1 := [f1]
			defer {
				unsafe { (&array(&arr1)).free() }
			}
			mut s1 := drift_make_schema(v1, arr1)!
			defer {
				s1.destroy()
			}
			mut hstate := DriftRpcHandlerState{}
			mut spec := rpc.new_method_spec('acme.v1.Echo', 'Ping', v1, true, false, 64,
				64)!
			defer {
				spec.destroy()
			}
			srv.register(spec, &s1, drift_rpc_handler, &hstate)!
			mut p := [u8(1)]
			defer {
				unsafe { p.free() }
			}
			mut req := rpc.new_call_request('acme.v1.Echo', 'Ping', schema.SchemaVersion{
				major: 2
				minor: 0
			}, '', p)!
			defer {
				req.destroy()
			}
			mut bg := bctx.background()
			if mut r := srv.dispatch(mut bg, unsafe { nil }, &req) {
				r.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'rpc_schema_evolution_incompatible' {
			mut srv := rpc.new_server(rpc.ServerConfig{
				binding:          .grpc_http2
				max_methods:      4
				compat_direction: .backward
				type_evolution:   .exact_only
				clock:            clk
			})!
			defer {
				srv.destroy()
			}
			f1 := schema.FieldSpec{
				id:          1
				name:        'id'
				kind:        .i64_t
				requirement: .required
			}
			f2 := schema.FieldSpec{
				id:          1
				name:        'id'
				kind:        .string_t
				requirement: .required
				max_bytes:   32
			}
			arr1 := [f1]
			arr2 := [f2]
			defer {
				unsafe {
					(&array(&arr1)).free()
					(&array(&arr2)).free()
				}
			}
			mut s1 := drift_make_schema(schema.SchemaVersion{ major: 1, minor: 0 }, arr1)!
			defer {
				s1.destroy()
			}
			mut s2 := drift_make_schema(schema.SchemaVersion{ major: 1, minor: 1 }, arr2)!
			defer {
				s2.destroy()
			}
			if _ := srv.check_schema_evolution(&s2, &s1) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'rpc_duplicate_method_rejected' {
			mut srv := rpc.new_server(rpc.ServerConfig{
				binding:          .grpc_http2
				max_methods:      4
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
			f1 := schema.FieldSpec{
				id:          1
				name:        'id'
				kind:        .i64_t
				requirement: .required
			}
			arr1 := [f1]
			defer {
				unsafe { (&array(&arr1)).free() }
			}
			mut s1 := drift_make_schema(v1, arr1)!
			defer {
				s1.destroy()
			}
			mut hstate := DriftRpcHandlerState{}
			mut spec := rpc.new_method_spec('acme.v1.Echo', 'Ping', v1, true, false, 64,
				64)!
			defer {
				spec.destroy()
			}
			srv.register(spec, &s1, drift_rpc_handler, &hstate)!
			if _ := srv.register(spec, &s1, drift_rpc_handler, &hstate) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(srv.method_count())
		}
		'rpc_stream_bounded_backpressure' {
			lim := int(ctx.when_int(case_id, 'int_limit')!)
			mut st := rpc.new_stream(rpc.StreamConfig{
				capacity:          lim
				max_message_bytes: 16
				backpressure:      .fail_fast
			})!
			defer {
				st.destroy()
			}
			mut p := [u8(1), 2]
			defer {
				unsafe { p.free() }
			}
			for _ in 0 .. lim {
				assert st.try_send(p)! == true
			}
			bool_out = st.try_send(p)!
			int_out = i64(st.len())
		}
		'rpc_stream_oversized_rejected' {
			lim := u64(ctx.when_int(case_id, 'int_limit')!)
			mut st := rpc.new_stream(rpc.StreamConfig{
				capacity:          2
				max_message_bytes: lim
				backpressure:      .fail_fast
			})!
			defer {
				st.destroy()
			}
			mut big := []u8{len: int(lim) + 1, init: u8(7)}
			defer {
				unsafe { big.free() }
			}
			if _ := st.try_send(big) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(st.len())
		}
		'rpc_canceled_context_zero_calls' {
			mut ep := wire.parse_endpoint('https://rpc.acme.test:443/v1', schemes, 256)!
			defer {
				ep.destroy()
			}
			mut tr_st := DriftRpcTransport{}
			tr := rpc.RpcTransportRef{
				self:         &tr_st
				call_fn:      drift_rpc_call
				binding:      .grpc_http2
				supports_tls: true
				name:         'drift-rpc'
			}
			mut client := rpc.new_client(rpc.ClientConfig{
				binding:         .grpc_http2
				endpoint:        ep
				tls:             drift_strict_tls()
				http_limits:     drift_http_limits()
				deadline_policy: .allow_unbounded
				clock:           clk
			}, tr)!
			defer {
				client.destroy()
			}
			v1 := schema.SchemaVersion{
				major: 1
				minor: 0
			}
			mut spec := rpc.new_method_spec('acme.v1.Echo', 'Ping', v1, true, false, 64,
				64)!
			defer {
				spec.destroy()
			}
			mut p := [u8(1)]
			defer {
				unsafe { p.free() }
			}
			mut req := rpc.new_call_request('acme.v1.Echo', 'Ping', v1, '', p)!
			defer {
				req.destroy()
			}
			mut bg := bctx.background()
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
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			int_out = i64(tr_st.calls)
		}
		else {
			return error('unsupported rpc drift operation: ${op}')
		}
	}

	mut obs_map := map[string]json2.Any{}
	obs_map['ok'] = json2.Any(ok)
	obs_map['error_code'] = json2.Any(err_code)
	obs_map['category'] = json2.Any(category)
	obs_map['int_output'] = json2.Any(int_out)
	obs_map['bool_output'] = json2.Any(bool_out)
	obs_map['bool_secondary'] = json2.Any(bool_sec)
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

fn test_wire_rpc_contract() ! {
	cases := [
		'client-requires-deadline-when-configured',
		'client-call-propagates-deadline-and-returns-ok',
		'server-rejects-missing-auth-subject',
		'server-rejects-incompatible-schema-major',
		'server-enforces-codec-schema-evolution',
		'server-rejects-duplicate-method-registration',
		'stream-backpressure-try-send-and-receive',
		'stream-rejects-oversized-message-atomic',
		'canceled-context-skips-rpc-transport',
		'call-preserves-terminal-tls-error',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'wire-rpc'
		test:     'tools.drift.tests.wire_rpc_drift_test#test_wire_rpc_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_rpc_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
