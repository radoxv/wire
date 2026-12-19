module main

import base.clock
import base.context as bctx
import base.errors
import drift_v
import observe
import tasks.resilience
import time
import wire
import x.json2

struct DriftMockTransport {
mut:
	calls         int
	closed_call   bool
	connect_error int
}

fn drift_connect(self voidptr, mut ctx bctx.Context, ep &wire.Endpoint, tls &wire.TlsPolicy) ! {
	_ = ctx
	_ = ep
	_ = tls
	mut st := unsafe { &DriftMockTransport(self) }
	st.calls++
	if st.connect_error != 0 {
		return errors.new_literal(st.connect_error, .invalid_input, 'mock trust store failure')
	}
}

fn drift_send(self voidptr, mut ctx bctx.Context, frame &wire.Frame) !int {
	_ = ctx
	mut st := unsafe { &DriftMockTransport(self) }
	st.calls++
	return frame.payload.len + 12
}

fn drift_recv(self voidptr, mut ctx bctx.Context, limits wire.FrameLimits) !wire.Frame {
	_ = ctx
	_ = limits
	mut st := unsafe { &DriftMockTransport(self) }
	st.calls++
	mut p := [u8(1), 2, 3]
	defer {
		unsafe { p.free() }
	}
	return wire.new_frame(1, 0, 1, p)
}

fn drift_close(self voidptr) ! {
	mut st := unsafe { &DriftMockTransport(self) }
	st.closed_call = true
}

fn run_core_case(mut ctx drift_v.DriftContext, case_id string) ! {
	op := ctx.when_str(case_id, 'operation')!
	mut ok := true
	mut err_code := ''
	mut category := ''
	mut status := ''
	mut int_out := i64(0)
	mut int_sec := i64(0)
	mut bool_out := false
	mut text_out := ''
	observed_writes := []string{}

	schemes := ['mqtts', 'https', 'http']
	defer {
		unsafe { (&array(&schemes)).free() }
	}

	match op {
		'core_endpoint_roundtrip' {
			raw := ctx.when_str(case_id, 'text_arg')!
			mut ep := wire.parse_endpoint(raw, schemes, 256)!
			defer {
				ep.destroy()
			}
			mut dst := []u8{len: 256}
			defer {
				unsafe { dst.free() }
			}
			n := ep.format_into(mut dst)!
			text_out = dst[..n].bytestr()
			bool_out = ep.is_secure_scheme()
		}
		'core_endpoint_userinfo_rejected' {
			raw := ctx.when_str(case_id, 'text_arg')!
			if mut ep := wire.parse_endpoint(raw, schemes, 256) {
				ep.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'core_endpoint_disallowed_scheme' {
			raw := ctx.when_str(case_id, 'text_arg')!
			if mut ep := wire.parse_endpoint(raw, schemes, 256) {
				ep.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'core_frame_roundtrip_and_tamper' {
			seq := u64(ctx.when_int(case_id, 'int_input')!)
			limits := wire.FrameLimits{
				max_frame_bytes:  128
				max_header_bytes: 32
			}
			mut payload := [u8(10), 20, 30]
			defer {
				unsafe { payload.free() }
			}
			mut f := wire.new_frame(2, 1, seq, payload)!
			defer {
				f.destroy()
			}
			mut buf := []u8{len: 128}
			defer {
				unsafe { buf.free() }
			}
			n := wire.encode_wire_frame_into(f, mut buf, .crc32c, limits)!
			mut dec, _ := wire.decode_wire_frame(buf[..n], .crc32c, limits)!
			int_out = i64(dec.sequence)
			bool_out = dec.payload == payload
			dec.destroy()
		}
		'core_frame_bitflip_corrupt' {
			seq := u64(ctx.when_int(case_id, 'int_input')!)
			limits := wire.FrameLimits{
				max_frame_bytes:  128
				max_header_bytes: 32
			}
			mut payload := [u8(10), 20, 30]
			defer {
				unsafe { payload.free() }
			}
			mut f := wire.new_frame(2, 1, seq, payload)!
			defer {
				f.destroy()
			}
			mut buf := []u8{len: 128}
			defer {
				unsafe { buf.free() }
			}
			n := wire.encode_wire_frame_into(f, mut buf, .crc32c, limits)!
			buf[n - 1] ^= u8(0x01)
			if mut bad, _ := wire.decode_wire_frame(buf[..n], .crc32c, limits) {
				bad.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'core_frame_encode_too_small' {
			lim := int(ctx.when_int(case_id, 'int_limit')!)
			limits := wire.FrameLimits{
				max_frame_bytes:  128
				max_header_bytes: 32
			}
			mut payload := [u8(1), 2, 3, 4]
			defer {
				unsafe { payload.free() }
			}
			mut f := wire.new_frame(1, 0, 1, payload)!
			defer {
				f.destroy()
			}
			mut dst := []u8{len: lim, init: u8(0x5a)}
			defer {
				unsafe { dst.free() }
			}
			if _ := wire.encode_wire_frame_into(f, mut dst, .crc32c, limits) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			mut untouched := true
			for b in dst {
				if b != u8(0x5a) {
					untouched = false
					break
				}
			}
			bool_out = untouched
		}
		'core_secure_scheme_plaintext_rejected' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1000)!
			defer {
				mc.destroy()
			}
			clk := observe.manual_clock_ref(mc)!
			mut ep := wire.parse_endpoint('mqtts://broker.acme.test:8883/v1', schemes,
				256)!
			defer {
				ep.destroy()
			}
			mut root := bctx.background()
			mut st := DriftMockTransport{}
			prov := wire.TransportProviderRef{
				self:         &st
				connect_fn:   drift_connect
				send_fn:      drift_send
				recv_fn:      drift_recv
				close_fn:     drift_close
				supports_tls: true
				name:         'drift-mock'
			}
			if mut conn := wire.connect(mut root, wire.SessionConfig{
				endpoint:  ep
				tls:       wire.TlsPolicy{
					mode: .disabled_plaintext_only
				}
				limits:    wire.FrameLimits{
					max_frame_bytes:  128
					max_header_bytes: 32
				}
				reconnect: wire.ReconnectPolicy{
					mode: .never
				}
				clock:     clk
			}, prov)
			{
				conn.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'core_connection_send_recv_close' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1000)!
			defer {
				mc.destroy()
			}
			clk := observe.manual_clock_ref(mc)!
			mut ep := wire.parse_endpoint('mqtts://broker.acme.test:8883/v1', schemes,
				256)!
			defer {
				ep.destroy()
			}
			mut root := bctx.background()
			mut st := DriftMockTransport{}
			prov := wire.TransportProviderRef{
				self:         &st
				connect_fn:   drift_connect
				send_fn:      drift_send
				recv_fn:      drift_recv
				close_fn:     drift_close
				supports_tls: true
				name:         'drift-mock'
			}
			mut conn := wire.connect(mut root, wire.SessionConfig{
				endpoint:  ep
				tls:       wire.TlsPolicy{
					mode:            .verify_strict
					min_version:     .tls_1_3
					verify_hostname: true
					trust_store_id:  'roots'
				}
				limits:    wire.FrameLimits{
					max_frame_bytes:  128
					max_header_bytes: 32
				}
				reconnect: wire.ReconnectPolicy{
					mode: .never
				}
				clock:     clk
			}, prov)!
			defer {
				conn.destroy()
			}
			mut p := [u8(1), 2]
			defer {
				unsafe { p.free() }
			}
			mut f := wire.new_frame(1, 0, 1, p)!
			defer {
				f.destroy()
			}
			_ = conn.send(mut root, f)!
			mut rcv := conn.receive(mut root)!
			rcv.destroy()
			int_out = i64(conn.frames_sent())
			int_sec = i64(conn.frames_received())
			conn.close()!
			status = if conn.state() == .closed { 'closed' } else { 'other' }
		}
		'core_reconnect_never_and_tls_predicate', 'core_connect_terminal_tls' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1000)!
			defer {
				mc.destroy()
			}
			clk := observe.manual_clock_ref(mc)!
			mut ep := wire.parse_endpoint('mqtts://broker.acme.test:8883/v1', schemes,
				256)!
			defer {
				ep.destroy()
			}
			mut root := bctx.background()
			mut st := DriftMockTransport{}
			terminal := op == 'core_connect_terminal_tls'
			if terminal {
				st.connect_error = int(ctx.when_int(case_id, 'int_input')!)
			}
			prov := wire.TransportProviderRef{
				self:         &st
				connect_fn:   drift_connect
				send_fn:      drift_send
				recv_fn:      drift_recv
				close_fn:     drift_close
				supports_tls: true
				name:         'drift-mock'
			}
			mut conn := wire.connect(mut root, wire.SessionConfig{
				endpoint:  ep
				tls:       wire.TlsPolicy{
					mode:            .verify_strict
					min_version:     .tls_1_3
					verify_hostname: true
					trust_store_id:  'roots'
				}
				limits:    wire.FrameLimits{
					max_frame_bytes:  128
					max_header_bytes: 32
				}
				reconnect: wire.ReconnectPolicy{
					mode:  .never
					retry: resilience.RetryPolicy{}
				}
				clock:     clk
			}, prov) or {
				if !terminal {
					return err
				}
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
				wire.Connection{}
			}
			defer {
				conn.destroy()
			}
			if terminal {
				int_out = i64(st.calls)
			} else {
				bool_out = wire.has_builtin_tls_stack()
				if _, _ := conn.next_reconnect_delay_ns(1, 1) {
					ok = true
				} else {
					ok = false
					err_code = '${errors.code_of(err)}'
					category = errors.code_name(errors.category_of(err))
					errors.destroy_error(err)
				}
			}
		}
		else {
			return error('unsupported operation: ${op}')
		}
	}

	mut obs_map := map[string]json2.Any{}
	obs_map['ok'] = json2.Any(ok)
	obs_map['error_code'] = json2.Any(err_code)
	obs_map['category'] = json2.Any(category)
	obs_map['status'] = json2.Any(status)
	obs_map['int_output'] = json2.Any(int_out)
	obs_map['int_secondary'] = json2.Any(int_sec)
	obs_map['bool_output'] = json2.Any(bool_out)
	obs_map['text_output'] = json2.Any(text_out)
	obs := json2.Any(obs_map).json_str()
	defer {
		unsafe {
			obs.free()
			if err_code != '' {
				err_code.free()
			}
			if text_out != '' {
				text_out.free()
			}
		}
	}
	ctx.check_projection(case_id, obs)!
	if !ctx.in_mutation {
		payload := json2.decode[json2.Any](obs)!
		ctx.record_observation_with_writes(case_id, payload, observed_writes)
	}
}

fn test_wire_core_contract() ! {
	cases := [
		'endpoint-parse-and-format-roundtrip',
		'endpoint-rejects-userinfo-credentials',
		'endpoint-rejects-unlisted-scheme',
		'frame-crc32c-roundtrip-and-tamper',
		'frame-bitflip-returns-corrupt-frame',
		'frame-encode-too-small-atomic',
		'secure-scheme-rejects-plaintext-tls-policy',
		'connection-lifecycle-and-limits',
		'reconnect-never-and-honest-tls-boundary',
		'connect-preserves-terminal-tls-error',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'wire-core'
		test:     'tools.drift.tests.wire_core_drift_test#test_wire_core_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_core_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
