module main

import base.clock
import base.context as bctx
import base.errors
import drift_v
import observe
import time
import wire
import wire.coap
import x.json2

struct DriftCoapTransport {
mut:
	override_tok bool
	resp_tok     []u8
	error_code   int
}

fn drift_coap_exchange(self voidptr, mut ctx bctx.Context, ep &wire.Endpoint, tls &wire.TlsPolicy, req &coap.Request, limits coap.CoapLimits) !coap.Response {
	_ = ctx
	_ = ep
	_ = tls
	_ = limits
	t := unsafe { &DriftCoapTransport(self) }
	if t.error_code != 0 {
		return errors.new_literal(t.error_code, .unsupported, 'mock dtls requirement failure')
	}
	tok := if t.override_tok { t.resp_tok } else { req.token }
	pay := [u8(0x4f), 0x4b]
	defer {
		unsafe { pay.free() }
	}
	return coap.new_response(.acknowledgement, coap.code_content, req.message_id, tok,
		pay, 1, false)
}

fn run_coap_case(mut ctx drift_v.DriftContext, case_id string) ! {
	op := ctx.when_str(case_id, 'operation')!
	mut ok := true
	mut err_code := ''
	mut category := ''
	mut status := ''
	mut int_out := i64(0)
	mut int_sec := i64(0)
	mut bool_out := false
	mut bool_sec := false
	mut text_out := ''
	mut hex_out := ''
	observed_writes := []string{}

	limits := coap.CoapLimits{
		max_payload_bytes: 256
		max_options:       8
		max_option_bytes:  256
		max_token_bytes:   8
	}

	match op {
		'coap_packet_roundtrip' {
			tok := [u8(0x11), 0x22]
			defer {
				unsafe { tok.free() }
			}
			v1 := [u8(`s`), u8(`e`), u8(`n`), u8(`s`)]
			defer {
				unsafe { v1.free() }
			}
			mut v2 := []u8{len: 20, init: u8(0x61)}
			defer {
				unsafe { v2.free() }
			}
			opts := [
				coap.CoapOption{
					number: 11
					value:  v1
				},
				coap.CoapOption{
					number: 300
					value:  v2
				},
			]
			defer {
				unsafe { opts.free() }
			}
			pay := [u8(0x01), 0x02, 0x03]
			defer {
				unsafe { pay.free() }
			}
			pkt := coap.Packet{
				msg_type:   .confirmable
				code:       coap.MethodCode.get.wire_code()
				message_id: 0x1234
				token:      tok
				options:    opts
				payload:    pay
			}
			mut buf := []u8{len: 128}
			defer {
				unsafe { buf.free() }
			}
			n := coap.encode_packet_into(&pkt, mut buf, limits)!
			mut dec := coap.decode_packet(buf[..n], limits)!
			defer {
				dec.destroy()
			}
			int_out = i64(dec.message_id)
			int_sec = i64(dec.options.len)
			bool_out = dec.payload == pay && dec.options[1].number == 300
		}
		'coap_reject_tkl_gt_8' {
			raw := [u8(0x49), 0x01, 0x00, 0x01]
			defer {
				unsafe { raw.free() }
			}
			if _ := coap.decode_packet(raw, limits) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'coap_reject_bare_marker' {
			raw := [u8(0x40), 0x01, 0x00, 0x01, 0xff]
			defer {
				unsafe { raw.free() }
			}
			if _ := coap.decode_packet(raw, limits) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'coap_encode_too_small_atomic' {
			lim := int(ctx.when_int(case_id, 'int_limit')!)
			pkt := coap.Packet{
				msg_type:   .confirmable
				code:       coap.MethodCode.get.wire_code()
				message_id: 1
			}
			mut dst := []u8{len: lim, init: u8(0x5a)}
			defer {
				unsafe { dst.free() }
			}
			if _ := coap.encode_packet_into(&pkt, mut dst, limits) {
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
		'coap_observe_wraparound' {
			bool_out = coap.is_newer_observe_seq(u32(0x00ffffff), 1000, u32(0x00000001),
				2000)
			bool_sec = coap.is_newer_observe_seq(u32(0x00000005), 1000, u32(0x00000003),
				2000)
		}
		'coap_insecure_rejected' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1000)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			schemes := ['coap', 'coaps']
			defer {
				unsafe { (&array(&schemes)).free() }
			}
			mut ep := wire.parse_endpoint('coap://sensor.local:5683/t', schemes, 256)!
			defer {
				ep.destroy()
			}
			mut tr := DriftCoapTransport{}
			if _ := coap.new_client(coap.ClientConfig{
				endpoint:           ep
				tls:                wire.TlsPolicy{
					mode: .disabled_plaintext_only
				}
				security_policy:    .require_dtls
				limits:             limits
				observe_max_age_ns: 10_000_000_000
				clock:              clk_ref
			}, coap.CoapTransportRef{
				self:          &tr
				exchange_fn:   drift_coap_exchange
				supports_dtls: true
				name:          'drift-coap'
			})
			{
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'coap_token_mismatch', 'coap_terminal_dtls' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1000)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			schemes := ['coap', 'coaps']
			defer {
				unsafe { (&array(&schemes)).free() }
			}
			mut ep := wire.parse_endpoint('coaps://sensor.local:5684/t', schemes, 256)!
			defer {
				ep.destroy()
			}
			bad_tok := [u8(0x99)]
			defer {
				unsafe { bad_tok.free() }
			}
			mut tr := DriftCoapTransport{
				override_tok: true
				resp_tok:     bad_tok
			}
			if op == 'coap_terminal_dtls' {
				tr.error_code = int(ctx.when_int(case_id, 'int_input')!)
			}
			mut client := coap.new_client(coap.ClientConfig{
				endpoint:           ep
				tls:                wire.TlsPolicy{
					mode:            .verify_strict
					min_version:     .tls_1_3
					verify_hostname: true
					trust_store_id:  'iot-ca'
				}
				security_policy:    .require_dtls
				limits:             limits
				observe_max_age_ns: 10_000_000_000
				clock:              clk_ref
			}, coap.CoapTransportRef{
				self:          &tr
				exchange_fn:   drift_coap_exchange
				supports_dtls: true
				name:          'drift-coap'
			})!
			defer {
				client.destroy()
			}
			mut bctx_val := bctx.background()
			defer {
				bctx_val.destroy()
			}
			req_tok := [u8(0x01), 0x02]
			defer {
				unsafe { req_tok.free() }
			}
			if mut response := client.get(mut bctx_val, '/t', req_tok) {
				response.destroy()
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
		}
		'coap_observe_handle_stale' {
			mut mc := clock.new_manual_clock(clock.from_v_time(time.unix(1700000000),
				.manual)!, 1000)!
			defer {
				mc.destroy()
			}
			clk_ref := observe.manual_clock_ref(mc)!
			schemes := ['coaps']
			defer {
				unsafe { (&array(&schemes)).free() }
			}
			mut ep := wire.parse_endpoint('coaps://sensor.local:5684/t', schemes, 256)!
			defer {
				ep.destroy()
			}
			mut tr := DriftCoapTransport{}
			mut client := coap.new_client(coap.ClientConfig{
				endpoint:           ep
				tls:                wire.TlsPolicy{
					mode:            .verify_strict
					min_version:     .tls_1_3
					verify_hostname: true
					trust_store_id:  'iot-ca'
				}
				security_policy:    .require_dtls
				limits:             limits
				observe_max_age_ns: 10_000_000_000
				clock:              clk_ref
			}, coap.CoapTransportRef{
				self:          &tr
				exchange_fn:   drift_coap_exchange
				supports_dtls: true
				name:          'drift-coap'
			})!
			defer {
				client.destroy()
			}
			mut bctx_val := bctx.background()
			defer {
				bctx_val.destroy()
			}
			tok := [u8(0x0a), 0x0b]
			defer {
				unsafe { tok.free() }
			}
			mut h := client.observe(mut bctx_val, '/t', tok)!
			defer {
				h.destroy()
			}
			pay := [u8(0x31)]
			defer {
				unsafe { pay.free() }
			}
			mut r10 := coap.new_response(.non_confirmable, coap.code_content, 2, tok, pay,
				10, true)!
			defer {
				r10.destroy()
			}
			h.accept_notification(&r10, 2000)!
			mut r5 := coap.new_response(.non_confirmable, coap.code_content, 3, tok, pay,
				5, true)!
			defer {
				r5.destroy()
			}
			if _ := h.accept_notification(&r5, 3000) {
				ok = true
			} else {
				ok = false
				err_code = '${errors.code_of(err)}'
				category = errors.code_name(errors.category_of(err))
				errors.destroy_error(err)
			}
			// Verify atomic: state remains at 10 (9 is rejected as stale, 11 is accepted, then 10 is rejected)
			mut r9 := coap.new_response(.non_confirmable, coap.code_content, 4, tok, pay,
				9, true)!
			defer {
				r9.destroy()
			}
			mut r9_stale := false
			if _ := h.accept_notification(&r9, 4000) {
				int_out = 9
			} else {
				r9_stale = errors.code_of(err) == coap.err_stale_observe
				errors.destroy_error(err)
			}
			mut r11 := coap.new_response(.non_confirmable, coap.code_content, 5, tok,
				pay, 11, true)!
			defer {
				r11.destroy()
			}
			mut r11_ok := false
			if _ := h.accept_notification(&r11, 5000) {
				r11_ok = true
			} else {
				errors.destroy_error(err)
			}
			mut r10_stale := false
			if _ := h.accept_notification(&r10, 6000) {
				r10_stale = false
			} else {
				r10_stale = errors.code_of(err) == coap.err_stale_observe
				errors.destroy_error(err)
			}
			if r9_stale && r11_ok && r10_stale {
				int_out = 10
			} else {
				int_out = -1
			}
		}
		'coap_observe_128s_boundary' {
			bool_out = coap.is_newer_observe_seq(100, 1000, 50, 1000 + coap.observe_reorder_window_ns)
			bool_sec = coap.is_newer_observe_seq(100, 1000, 50, 1000 + coap.observe_reorder_window_ns + 1)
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
	obs_map['bool_secondary'] = json2.Any(bool_sec)
	obs_map['text_output'] = json2.Any(text_out)
	obs_map['hex_output'] = json2.Any(hex_out)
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
			if hex_out != '' {
				hex_out.free()
			}
		}
	}
	ctx.check_projection(case_id, obs)!
	if !ctx.in_mutation {
		payload := json2.decode[json2.Any](obs)!
		ctx.record_observation_with_writes(case_id, payload, observed_writes)
	}
}

fn test_wire_coap_contract() ! {
	cases := [
		'packet-roundtrip-extended-options-and-payload',
		'packet-rejects-tkl-gt-8',
		'packet-rejects-bare-payload-marker',
		'encode-too-small-atomic',
		'observe-24bit-wraparound-and-stale-rejection',
		'client-rejects-insecure-coap-without-opt-in',
		'client-rejects-mismatched-response-token',
		'observe-handle-rejects-stale-notification-atomic',
		'observe-rfc7641-exact-128s-ordering-boundary',
		'exchange-preserves-terminal-dtls-error',
	]
	outcome := drift_v.run_drift_case(drift_v.RunOptions{
		contract: 'wire-coap'
		test:     'tools.drift.tests.wire_coap_drift_test#test_wire_coap_contract'
		cases:    cases
	}, fn (mut ctx drift_v.DriftContext) ! {
		for cid in ctx.cases {
			run_coap_case(mut ctx, cid)!
		}
	})!
	assert outcome == 'passed'
}
